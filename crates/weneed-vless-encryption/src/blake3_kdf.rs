// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Pure-Rust, zero-`unsafe` BLAKE3 `DERIVE_KEY_CONTEXT` hash for arbitrary-byte
//! contexts, paired with upstream `blake3::hazmat::HasherExt::new_from_context_key`.
//!
//! VLESS encryption passes raw (potentially non-UTF-8) transcript and record bytes
//! as the BLAKE3 KDF context, matching Go's `lukechampine.com/blake3` and the
//! official BLAKE3 C API `blake3_hasher_init_derive_key_raw`. Computing the 32-byte
//! `context_key` directly per BLAKE3 spec §2.1–§2.2 lets us consume unmodified
//! upstream `blake3` from crates.io with zero vendor patches.

use blake3::Hasher;
use blake3::hazmat::HasherExt as _;
use zeroize::{Zeroize as _, Zeroizing};

use crate::SHARED_KEY_LEN;

const IV: [u32; 8] = [
    0x6a09_e667,
    0xbb67_ae85,
    0x3c6e_f372,
    0xa54f_f53a,
    0x510e_527f,
    0x9b05_688c,
    0x1f83_d9ab,
    0x5be0_cd19,
];
const BLOCK_LEN: usize = 64;
const BLOCK_LEN_U32: u32 = 64;
const CHUNK_LEN: usize = 1024;
const FLAG_CHUNK_START: u32 = 1 << 0;
const FLAG_CHUNK_END: u32 = 1 << 1;
const FLAG_PARENT: u32 = 1 << 2;
const FLAG_ROOT: u32 = 1 << 3;
const FLAG_DERIVE_KEY_CONTEXT: u32 = 1 << 5;
const MSG_PERMUTATION: [usize; 16] = [2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8];
// Maximum BLAKE3 Merkle-tree depth for inputs up to 2^64 - 1 bytes.
const MAX_CV_STACK_DEPTH: usize = 54;

/// Runs BLAKE3 key derivation with an arbitrary-byte `context` slice.
#[must_use]
pub(crate) fn derive_key_raw_bytes(
    context: &[u8],
    key_material: &[u8],
) -> Zeroizing<[u8; SHARED_KEY_LEN]> {
    let context_key = hash_derive_key_context_bytes(context);
    let mut hasher = Zeroizing::new(Hasher::new_from_context_key(&context_key));
    hasher.update(key_material);
    Zeroizing::new(*hasher.finalize().as_bytes())
}

/// Computes the 32-byte BLAKE3 KDF `context_key` for an arbitrary byte slice.
fn hash_derive_key_context_bytes(context: &[u8]) -> Zeroizing<[u8; SHARED_KEY_LEN]> {
    if context.len() <= CHUNK_LEN {
        let mut node = compress_chunk(&IV, 0, FLAG_DERIVE_KEY_CONTEXT, context);
        let out = node.root_bytes_32();
        node.zeroize_node();
        return Zeroizing::new(out);
    }

    let mut cv_stack = [[0_u32; 8]; MAX_CV_STACK_DEPTH];
    let mut stack_len: usize = 0;

    let total_chunks = context.len().div_ceil(CHUNK_LEN);
    let init_chunks = total_chunks.saturating_sub(1);

    let mut chunk_iter = context.chunks(CHUNK_LEN);
    for chunk_idx in 0..init_chunks {
        let Some(chunk) = chunk_iter.next() else {
            break;
        };
        let mut node = compress_chunk(&IV, chunk_idx as u64, FLAG_DERIVE_KEY_CONTEXT, chunk);
        let mut new_cv = node.chaining_value();
        node.zeroize_node();

        let mut completed = (chunk_idx as u64) + 1;
        while (completed & 1) == 0 && stack_len > 0 {
            stack_len -= 1;
            let left = cv_stack[stack_len];
            cv_stack[stack_len].zeroize();
            let mut merged = parent_output(left, new_cv, &IV, FLAG_DERIVE_KEY_CONTEXT);
            new_cv = merged.chaining_value();
            merged.zeroize_node();
            completed >>= 1;
        }
        if let Some(slot) = cv_stack.get_mut(stack_len) {
            *slot = new_cv;
            stack_len += 1;
        }
        new_cv.zeroize();
    }

    let last_chunk = chunk_iter.next().unwrap_or(&[]);
    let mut node = compress_chunk(&IV, init_chunks as u64, FLAG_DERIVE_KEY_CONTEXT, last_chunk);
    while stack_len > 0 {
        stack_len -= 1;
        let mut left = cv_stack[stack_len];
        cv_stack[stack_len].zeroize();
        let mut right = node.chaining_value();
        node.zeroize_node();
        node = parent_output(left, right, &IV, FLAG_DERIVE_KEY_CONTEXT);
        left.zeroize();
        right.zeroize();
    }

    let out = node.root_bytes_32();
    node.zeroize_node();
    cv_stack.zeroize();
    Zeroizing::new(out)
}

#[inline]
fn quarter_round(
    state: &mut [u32; 16],
    a_idx: usize,
    b_idx: usize,
    c_idx: usize,
    d_idx: usize,
    mx: u32,
    my: u32,
) {
    state[a_idx] = state[a_idx].wrapping_add(state[b_idx]).wrapping_add(mx);
    state[d_idx] = (state[d_idx] ^ state[a_idx]).rotate_right(16);
    state[c_idx] = state[c_idx].wrapping_add(state[d_idx]);
    state[b_idx] = (state[b_idx] ^ state[c_idx]).rotate_right(12);
    state[a_idx] = state[a_idx].wrapping_add(state[b_idx]).wrapping_add(my);
    state[d_idx] = (state[d_idx] ^ state[a_idx]).rotate_right(8);
    state[c_idx] = state[c_idx].wrapping_add(state[d_idx]);
    state[b_idx] = (state[b_idx] ^ state[c_idx]).rotate_right(7);
}

fn round(state: &mut [u32; 16], words: &[u32; 16]) {
    // Column step.
    quarter_round(state, 0, 4, 8, 12, words[0], words[1]);
    quarter_round(state, 1, 5, 9, 13, words[2], words[3]);
    quarter_round(state, 2, 6, 10, 14, words[4], words[5]);
    quarter_round(state, 3, 7, 11, 15, words[6], words[7]);
    // Diagonal step.
    quarter_round(state, 0, 5, 10, 15, words[8], words[9]);
    quarter_round(state, 1, 6, 11, 12, words[10], words[11]);
    quarter_round(state, 2, 7, 8, 13, words[12], words[13]);
    quarter_round(state, 3, 4, 9, 14, words[14], words[15]);
}

fn first_eight_words(full: [u32; 16]) -> [u32; 8] {
    [
        full[0], full[1], full[2], full[3], full[4], full[5], full[6], full[7],
    ]
}

fn compress(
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
        chaining_value[0],
        chaining_value[1],
        chaining_value[2],
        chaining_value[3],
        chaining_value[4],
        chaining_value[5],
        chaining_value[6],
        chaining_value[7],
        IV[0],
        IV[1],
        IV[2],
        IV[3],
        counter_lo,
        counter_hi,
        block_len,
        flags,
    ];
    let mut message = *block_words;
    round(&mut state, &message);
    for _ in 0..6 {
        let mut permuted = [0_u32; 16];
        for (dst, &src_idx) in permuted.iter_mut().zip(MSG_PERMUTATION.iter()) {
            *dst = message[src_idx];
        }
        message = permuted;
        round(&mut state, &message);
    }
    message.zeroize();
    let (lo, hi) = state.split_at_mut(8);
    for ((low_word, high_word), &cv_word) in lo.iter_mut().zip(hi.iter_mut()).zip(chaining_value) {
        *low_word ^= *high_word;
        *high_word ^= cv_word;
    }
    state
}

struct OutputNode {
    input_chaining_value: [u32; 8],
    block_words: [u32; 16],
    counter: u64,
    block_len: u32,
    flags: u32,
}

impl OutputNode {
    fn chaining_value(&self) -> [u32; 8] {
        let mut full = compress(
            &self.input_chaining_value,
            &self.block_words,
            self.counter,
            self.block_len,
            self.flags,
        );
        let cv = first_eight_words(full);
        full.zeroize();
        cv
    }

    fn root_bytes_32(&self) -> [u8; 32] {
        let mut full = compress(
            &self.input_chaining_value,
            &self.block_words,
            self.counter,
            self.block_len,
            self.flags | FLAG_ROOT,
        );
        let mut out = [0_u8; 32];
        let (out_words, _) = out.as_chunks_mut::<4>();
        for (slot, &word) in out_words.iter_mut().zip(full.iter()) {
            *slot = word.to_le_bytes();
        }
        full.zeroize();
        out
    }

    fn zeroize_node(&mut self) {
        self.input_chaining_value.zeroize();
        self.block_words.zeroize();
    }
}

fn words_from_block(block: &[u8]) -> [u32; 16] {
    let mut padded = [0_u8; BLOCK_LEN];
    for (dst, &src) in padded.iter_mut().zip(block) {
        *dst = src;
    }
    let mut words = [0_u32; 16];
    let (chunks, _) = padded.as_chunks::<4>();
    for (slot, &chunk) in words.iter_mut().zip(chunks) {
        *slot = u32::from_le_bytes(chunk);
    }
    padded.zeroize();
    words
}

fn parent_output(left: [u32; 8], right: [u32; 8], key_words: &[u32; 8], flags: u32) -> OutputNode {
    let mut block_words = [0_u32; 16];
    block_words[..8].copy_from_slice(&left);
    block_words[8..].copy_from_slice(&right);
    OutputNode {
        input_chaining_value: *key_words,
        block_words,
        counter: 0,
        block_len: BLOCK_LEN_U32,
        flags: flags | FLAG_PARENT,
    }
}

fn compress_chunk(key_words: &[u32; 8], chunk_counter: u64, flags: u32, chunk: &[u8]) -> OutputNode {
    let mut cv = *key_words;
    if chunk.is_empty() {
        return OutputNode {
            input_chaining_value: cv,
            block_words: [0_u32; 16],
            counter: chunk_counter,
            block_len: 0,
            flags: flags | FLAG_CHUNK_START | FLAG_CHUNK_END,
        };
    }
    let blocks_len = chunk.len().div_ceil(BLOCK_LEN);
    for (idx, block) in chunk.chunks(BLOCK_LEN).enumerate() {
        let mut block_flags = flags;
        if idx == 0 {
            block_flags |= FLAG_CHUNK_START;
        }
        let block_len_u32 = u32::try_from(block.len()).unwrap_or(BLOCK_LEN_U32);
        if idx + 1 == blocks_len {
            block_flags |= FLAG_CHUNK_END;
            return OutputNode {
                input_chaining_value: cv,
                block_words: words_from_block(block),
                counter: chunk_counter,
                block_len: block_len_u32,
                flags: block_flags,
            };
        }
        let mut words = words_from_block(block);
        let mut compressed = compress(&cv, &words, chunk_counter, block_len_u32, block_flags);
        words.zeroize();
        cv = first_eight_words(compressed);
        compressed.zeroize();
    }
    OutputNode {
        input_chaining_value: cv,
        block_words: [0_u32; 16],
        counter: chunk_counter,
        block_len: 0,
        flags: flags | FLAG_CHUNK_START | FLAG_CHUNK_END,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn context_key_and_derive_key_match_upstream_across_all_merkle_boundaries() {
        let key_lengths = [0_usize, 1, 32, 64, 1_025, 4_096];
        let context_lengths = [
            0_usize, 1, 31, 63, 64, 65, 127, 128, 1_023, 1_024, 1_025, 2_047, 2_048, 2_049,
            3_072, 4_096, 4_097, 7_168, 16_640, 32_769,
        ];

        for &ctx_len in &context_lengths {
            let context: String = (0..ctx_len)
                .map(|i| char::from(b'a' + u8::try_from(i % 26).unwrap()))
                .collect();
            let got_ctx_key = hash_derive_key_context_bytes(context.as_bytes());
            let expected_ctx_key = blake3::hazmat::hash_derive_key_context(&context);
            assert_eq!(
                *got_ctx_key, expected_ctx_key,
                "context_key mismatch at ctx_len={ctx_len}"
            );

            for &key_len in &key_lengths {
                let key_material: Vec<u8> = (0..key_len)
                    .map(|i| u8::try_from((i * 37 + 13) % 256).unwrap())
                    .collect();
                let got = derive_key_raw_bytes(context.as_bytes(), &key_material);
                let expected = blake3::derive_key(&context, &key_material);
                assert_eq!(
                    *got, expected,
                    "derive_key mismatch at ctx_len={ctx_len}, key_len={key_len}"
                );
            }
        }
    }

    #[test]
    fn non_utf8_binary_contexts_are_domain_separated_and_deterministic() {
        let key_material = [0x5a_u8; 64];
        for len in [9_usize, 64, 1_024, 1_025, 16_640] {
            let binary_context: Vec<u8> = (0..len)
                .map(|i| 0x80_u8.wrapping_add(u8::try_from(i % 128).unwrap()))
                .collect();
            assert!(std::str::from_utf8(&binary_context).is_err());

            let derived_a = derive_key_raw_bytes(&binary_context, &key_material);
            let derived_b = derive_key_raw_bytes(&binary_context, &key_material);
            assert_eq!(*derived_a, *derived_b);

            let plain_hash = *blake3::hash(&binary_context).as_bytes();
            let ctx_key = hash_derive_key_context_bytes(&binary_context);
            assert_ne!(*ctx_key, plain_hash);
            assert_ne!(*derived_a, *blake3::hash(&key_material).as_bytes());
        }
    }
}
