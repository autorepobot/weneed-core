// Copyright (c) 2012 The OpenSSL Project. All rights reserved.
// SPDX-License-Identifier: Apache-2.0
//
// Protocol-layer structure follows AWS-LC's tls_cbc.c secret-suffix SHA1
// finalization and rotating MAC extraction. SHA1 compression is exclusively
// the pinned RustCrypto sha1 0.11.0 safe API; no local compression rounds.

use sha1::block_api::{compress, Sha1Core};
use sha1::digest::block_api::{Buffer, UpdateCore};
use sha1::digest::common::hazmat::{SerializableState, SerializedState};
use subtle::{Choice, ConditionallySelectable, ConstantTimeEq, ConstantTimeGreater};
use zeroize::{Zeroize, Zeroizing};

const MAC: usize = 20;
const HASH_BLOCK: usize = 64;
const AAD: usize = 13;
const IV: [u32; 5] = [
    0x6745_2301,
    0xefcd_ab89,
    0x98ba_dcfe,
    0x1032_5476,
    0xc3d2_e1f0,
];

pub(super) struct Key {
    inner: [u32; 5],
    outer: [u32; 5],
}

impl Drop for Key {
    fn drop(&mut self) {
        self.inner.zeroize();
        self.outer.zeroize();
    }
}


/// Select eight padding bytes using public offsets and fixed-width arithmetic.
/// Every lane subtracts at most 127 from 128..255, so no borrow crosses a lane.
/// If the original high bits differ, that bit alone decides the comparison.
#[inline]
fn padding_mask8(last: u8, public_start: u8) -> u64 {
    const LANES: u64 = 0x0101_0101_0101_0101;
    const HIGH: u64 = 0x8080_8080_8080_8080;
    const LOW: u64 = 0x7f7f_7f7f_7f7f_7f7f;
    const OFFSETS: u64 = 0x0001_0203_0405_0607;
    // public_start is a multiple of eight in 0..=248. All sums fit each byte.
    let offsets = u64::from(public_start) * LANES + OFFSETS;
    let repeated = u64::from(last) * LANES;
    let low_ge = (((repeated & LOW) | HIGH) - (offsets & LOW)) & HIGH;
    let different_high = (repeated ^ offsets) & HIGH;
    let ge = (low_ge & !different_high) | (repeated & different_high);
    (ge >> 7) * 0xff
}

#[inline]
fn verify_padding(body: &[u8]) -> Choice {
    let candidates = (body.len() - MAC).min(256);
    let last = body[body.len() - 1];
    let repeated = u64::from(last) * 0x0101_0101_0101_0101;
    let whole = candidates / 8;
    let mut mismatch = 0u64;
    for group in 0..whole {
        let offset = group * 8;
        let end = body.len() - offset;
        // A little-endian load keeps memory order: the last byte is the
        // high lane, matching public offsets 7,6,...,0 without byte reversal.
        let word = u64::from_le_bytes(body[end - 8..end].try_into().unwrap());
        let mask = padding_mask8(last, u8::try_from(offset).unwrap());
        mismatch |= (word ^ repeated) & mask;
    }
    // The remainder is public. Preserve the original scalar rule for every
    // possible public body length, including direct verifier test inputs.
    for offset in whole * 8..candidates {
        let offset = u16::try_from(offset).expect("public padding offset <=255");
        let delta = i32::from(last) - i32::from(offset);
        let required = ((!delta) >> 31).to_ne_bytes()[0];
        mismatch |= u64::from((body[body.len() - 1 - usize::from(offset)] ^ last) & required);
    }
    let fits = u16::try_from(candidates)
        .expect("public candidate count <=256")
        .ct_gt(&u16::from(last));
    fits & mismatch.ct_eq(&0)
}

impl Key {
    pub(super) fn new(key: &[u8]) -> Self {
        // The public record factory rejects every other MAC-key length first.
        assert_eq!(key.len(), MAC);
        let mut pad = Zeroizing::new([0x36; HASH_BLOCK]);
        for (pad, key) in pad.iter_mut().zip(key) {
            *pad ^= key;
        }
        let mut inner = Zeroizing::new(IV);
        compress(&mut inner, core::slice::from_ref(&*pad));
        for byte in pad.iter_mut() {
            *byte ^= 0x6a;
        }
        let mut outer = Zeroizing::new(IV);
        compress(&mut outer, core::slice::from_ref(&*pad));
        Self {
            inner: *inner,
            outer: *outer,
        }
    }

    pub(super) fn verify(&self, header: &[u8; AAD], body: &[u8], content_len: u16) -> Choice {
        let candidates = (body.len() - MAC).min(256);
        let last = body[body.len() - 1];
        let mut mismatch = 0u8;
        for offset in 0..candidates {
            let offset = u16::try_from(offset).expect("public padding offset <=255");
            let delta = i32::from(last) - i32::from(offset);
            let required = ((!delta) >> 31).to_ne_bytes()[0];
            mismatch |= (body[body.len() - 1 - usize::from(offset)] ^ last) & required;
        }
        let fits = u16::try_from(candidates)
            .expect("public candidate count <=256")
            .ct_gt(&u16::from(last));
        let padding_ok = fits & mismatch.ct_eq(&0);
        let computed = self.sign(header, body, content_len);
        let received = copy_record_mac(body, content_len);
        padding_ok & computed[..].ct_eq(&received[..])
    }

    pub(super) fn verify_aes(&self, header: &[u8; AAD], body: &[u8], content_len: u16) -> Choice {
        let padding_ok = verify_padding(body);
        let computed = self.sign(header, body, content_len);
        let received = copy_record_mac(body, content_len);
        padding_ok & computed[..].ct_eq(&received[..])
    }

    fn sign(&self, header: &[u8; AAD], body: &[u8], content_len: u16) -> Zeroizing<[u8; MAC]> {
        let min_content = body.len().saturating_sub(MAC + 256);
        let max_content = body.len() - MAC - 1;
        let public_prefix_blocks = (AAD + min_content) / HASH_BLOCK;
        let max_blocks = (AAD + max_content + 9).div_ceil(HASH_BLOCK);
        // Secret values are data/masks only. Never use them as an index or bound.
        let message_len = u64::from(content_len).wrapping_add(u64::try_from(AAD).unwrap());
        let message_word = message_len >> 3;
        let message_word_i32 = i32::try_from(message_word).expect("message word index is at most 8193");
        let message_remainder = u8::try_from(message_len & 7).unwrap();
        let last_block = message_len.wrapping_add(8) >> 6;
        let bit_length = Zeroizing::new(message_len.wrapping_add(64).wrapping_mul(8).to_be_bytes());
        let mut state = Zeroizing::new(self.inner);
        let mut result = Zeroizing::new([0u32; 5]);
        let mut block = Zeroizing::new([0u8; HASH_BLOCK]);

        if public_prefix_blocks >= 2 {
            // Public-length dispatch only. Serialize the already-precomputed
            // inner state and let the mature block buffer batch full blocks.
            let mut serialized = Zeroizing::new([0u8; 28]);
            for (chunk, word) in serialized[..MAC].chunks_exact_mut(4).zip(self.inner.iter()) {
                chunk.copy_from_slice(&word.to_le_bytes());
            }
            serialized[MAC..].copy_from_slice(&1u64.to_le_bytes());
            let mut core = {
                let serialized_state: &SerializedState<Sha1Core> = (&*serialized).into();
                Sha1Core::deserialize(serialized_state).expect("valid saved SHA1 state")
            };
            let mut buffer = Buffer::<Sha1Core>::default();
            buffer.digest_blocks(header, |blocks| core.update_blocks(blocks));
            buffer.digest_blocks(&body[..min_content], |blocks| core.update_blocks(blocks));
            let prefix_state = Zeroizing::<[u8; 28]>::new(core.serialize().into());
            for (word, chunk) in state.iter_mut().zip(prefix_state[..MAC].chunks_exact(4)) {
                *word = u32::from_le_bytes(chunk.try_into().unwrap());
            }
        } else {
            for index in 0..public_prefix_blocks {
                fill_public_block(&mut block, header, body, index * HASH_BLOCK, max_content);
                compress(&mut state, core::slice::from_ref(&*block));
            }
        }
        let tail_start = u64::try_from(public_prefix_blocks * HASH_BLOCK).unwrap();
        let separator_active = message_len.ct_gt(&tail_start) | tail_start.ct_eq(&message_len);
        let mut patterns = Zeroizing::new([u64::MAX, 0x80]);
        for (bit, shift) in [8u32, 16, 32].into_iter().enumerate() {
            let use_shift = Choice::from((message_remainder >> bit) & 1);
            patterns[0] = u64::conditional_select(&patterns[0], &(patterns[0] << shift), use_shift);
            patterns[1] = u64::conditional_select(&patterns[1], &(patterns[1] << shift), use_shift);
        }
        patterns[1] &= mask64(separator_active);
        let prefix = Zeroizing::new(!patterns[0]);
        for index in public_prefix_blocks..max_blocks {
            if index * HASH_BLOCK >= AAD + max_content {
                // This public block has no header or possible content bytes.
                // (zero & secret_data_mask) is zero for every secret length;
                // retain the separator even for out-of-domain u16 lengths.
                // The complete block is overwritten and its guard still wipes it.
                for (word_offset, chunk) in block.chunks_exact_mut(8).enumerate() {
                    let public_word = index * 8 + word_offset;
                    let is_separator = message_word.ct_eq(&u64::try_from(public_word).unwrap());
                    let output = Zeroizing::new(patterns[1] & mask64(is_separator));
                    chunk.copy_from_slice(&output.to_le_bytes());
                }
            } else {
                fill_public_block(&mut block, header, body, index * HASH_BLOCK, max_content);
                for (word_offset, chunk) in block.chunks_exact_mut(8).enumerate() {
                    let public_word = index * 8 + word_offset;
                    let public_word_i32 = i32::try_from(public_word).expect("public word index is at most 8191");
                    let delta = public_word_i32 - message_word_i32;
                    let is_data = Choice::from(((delta >> 31) & 1) as u8);
                    let is_separator = message_word.ct_eq(&u64::try_from(public_word).unwrap());
                    let is_separator_mask = mask64(is_separator);
                    let data_mask = mask64(is_data) | (*prefix & is_separator_mask);
                    let input = u64::from_le_bytes(chunk.as_ref().try_into().unwrap());
                    let mut output = Zeroizing::new([input, data_mask, 0u64]);
                    output[2] = (output[0] & output[1]) | (patterns[1] & is_separator_mask);
                    chunk.copy_from_slice(&output[2].to_le_bytes());
                }
            }
            let is_last = u64::try_from(index).unwrap().ct_eq(&last_block);
            for (offset, length_byte) in bit_length.iter().enumerate() {
                block[HASH_BLOCK - 8 + offset] |= length_byte & mask(is_last);
            }
            compress(&mut state, core::slice::from_ref(&*block));
            for (saved, current) in result.iter_mut().zip(state.iter()) {
                *saved = u32::conditional_select(saved, current, is_last);
            }
        }

        // The outer message always contains exactly 20 digest bytes.
        block.fill(0);
        for (chunk, word) in block[..MAC].chunks_exact_mut(4).zip(result.iter()) {
            chunk.copy_from_slice(&word.to_be_bytes());
        }
        block[MAC] = 0x80;
        block[HASH_BLOCK - 8..].copy_from_slice(&672u64.to_be_bytes());
        state.copy_from_slice(&self.outer);
        compress(&mut state, core::slice::from_ref(&*block));
        let mut output = Zeroizing::new([0u8; MAC]);
        for (chunk, word) in output.chunks_exact_mut(4).zip(state.iter()) {
            chunk.copy_from_slice(&word.to_be_bytes());
        }
        output
    }

    #[cfg(test)]
    fn sign_reference(&self, header: &[u8; AAD], body: &[u8], content_len: u16) -> Zeroizing<[u8; MAC]> {
        let min_content = body.len().saturating_sub(MAC + 256);
        let max_content = body.len() - MAC - 1;
        let public_prefix_blocks = (AAD + min_content) / HASH_BLOCK;
        let max_blocks = (AAD + max_content + 9).div_ceil(HASH_BLOCK);
        // Secret values are data/masks only. Never use them as an index or bound.
        let message_len = u64::from(content_len).wrapping_add(u64::try_from(AAD).unwrap());
        let last_block = message_len.wrapping_add(8) >> 6;
        let bit_length = Zeroizing::new(message_len.wrapping_add(64).wrapping_mul(8).to_be_bytes());
        let mut state = Zeroizing::new(self.inner);
        let mut result = Zeroizing::new([0u32; 5]);
        let mut block = Zeroizing::new([0u8; HASH_BLOCK]);

        for index in 0..public_prefix_blocks {
            fill_public_block(&mut block, header, body, index * HASH_BLOCK, max_content);
            compress(&mut state, core::slice::from_ref(&*block));
        }
        for index in public_prefix_blocks..max_blocks {
            fill_public_block(&mut block, header, body, index * HASH_BLOCK, max_content);
            for (offset, byte) in block.iter_mut().enumerate() {
                let position = u64::try_from(index * HASH_BLOCK + offset).unwrap();
                let is_data = message_len.ct_gt(&position);
                let is_padding = position.ct_eq(&message_len);
                *byte = (*byte & mask(is_data)) | (0x80 & mask(is_padding));
            }
            let is_last = u64::try_from(index).unwrap().ct_eq(&last_block);
            for (offset, length_byte) in bit_length.iter().enumerate() {
                block[HASH_BLOCK - 8 + offset] |= length_byte & mask(is_last);
            }
            compress(&mut state, core::slice::from_ref(&*block));
            for (saved, current) in result.iter_mut().zip(state.iter()) {
                *saved = u32::conditional_select(saved, current, is_last);
            }
        }

        // The outer message always contains exactly 20 digest bytes.
        block.fill(0);
        for (chunk, word) in block[..MAC].chunks_exact_mut(4).zip(result.iter()) {
            chunk.copy_from_slice(&word.to_be_bytes());
        }
        block[MAC] = 0x80;
        block[HASH_BLOCK - 8..].copy_from_slice(&672u64.to_be_bytes());
        state.copy_from_slice(&self.outer);
        compress(&mut state, core::slice::from_ref(&*block));
        let mut output = Zeroizing::new([0u8; MAC]);
        for (chunk, word) in output.chunks_exact_mut(4).zip(state.iter()) {
            chunk.copy_from_slice(&word.to_be_bytes());
        }
        output
    }
}

fn mask(choice: Choice) -> u8 {
    0u8.wrapping_sub(choice.unwrap_u8())
}

fn mask64(choice: Choice) -> u64 {
    0u64.wrapping_sub(u64::from(choice.unwrap_u8()))
}

fn fill_public_block(
    block: &mut [u8; HASH_BLOCK],
    header: &[u8; AAD],
    body: &[u8],
    start: usize,
    max_content: usize,
) {
    block.fill(0);
    let header_bytes = AAD.saturating_sub(start).min(HASH_BLOCK);
    if header_bytes > 0 {
        block[..header_bytes].copy_from_slice(&header[start..start + header_bytes]);
    }
    let data_start = start.saturating_sub(AAD);
    let take = (HASH_BLOCK - header_bytes).min(max_content.saturating_sub(data_start));
    if take > 0 {
        block[header_bytes..header_bytes + take]
            .copy_from_slice(&body[data_start..data_start + take]);
    }
}

// Record-only group count. The caller has publicly framed a minimum body of
// 32 bytes for AES or 24 bytes for 3DES and computes
// content_len=(N-21-body[N-1]) mod 65536 before authentication. This formula
// is intentionally not used by the general-domain helper or its N=0/1/19 tests.
fn record_group_count(body_len: usize) -> usize {
    body_len.saturating_sub(MAC).div_ceil(8).min(32)
}

fn copy_record_mac(body: &[u8], content_len: u16) -> Zeroizing<[u8; MAC]> {
    let scan_start = body.len().saturating_sub(MAC + 256);
    let relative = u64::from(content_len).wrapping_sub(u64::try_from(scan_start).unwrap());
    let secret_group = relative >> 3;
    let secret_offset = u8::try_from(relative & 7).unwrap();
    let mut words = Zeroizing::new([0u64; 4]);

    // Public 8-byte groups select a 32-byte window. Only public N determines
    // group count, addresses and tail zero filling; C is comparison data only.
    let groups = record_group_count(body.len());
    for group_index in 0..groups {
        let start = scan_start + group_index * 8;
        let mut window = Zeroizing::new([0u64; 4]);
        if start.saturating_add(32) <= body.len() {
            for (word, chunk) in window.iter_mut().zip(body[start..start + 32].chunks_exact(8)) {
                *word = u64::from_le_bytes(chunk.try_into().unwrap());
            }
        } else {
            let take = body.len() - start;
            let mut padded = Zeroizing::new([0u8; 32]);
            padded[..take].copy_from_slice(&body[start..]);
            for (word, chunk) in window.iter_mut().zip(padded.chunks_exact(8)) {
                *word = u64::from_le_bytes(chunk.try_into().unwrap());
            }
        }
        let is_group = u64::try_from(group_index).unwrap().ct_eq(&secret_group);
        for (saved, current) in words.iter_mut().zip(window.iter()) {
            *saved = u64::conditional_select(saved, current, is_group);
        }
    }

    // Select a secret byte offset only through three fixed shifts. All source
    // words are read before any destination word is conditionally replaced.
    // Select a secret byte offset only through three fixed shifts. All source
    // words are read before any destination word is conditionally replaced.
    let mut shifted = Zeroizing::new([0u64; 4]);
    for (bit, shift) in [8u32, 16, 32].into_iter().enumerate() {
        for index in 0..4 {
            shifted[index] = if index < 3 {
                (words[index] >> shift) | (words[index + 1] << (64 - shift))
            } else {
                words[index] >> shift
            };
        }
        let use_shift = Choice::from((secret_offset >> bit) & 1);
        for index in 0..4 {
            words[index] = u64::conditional_select(&words[index], &shifted[index], use_shift);
        }
    }

    let tail = Zeroizing::new((words[2] as u32).to_le_bytes());
    let mut output = Zeroizing::new([0u8; MAC]);
    output[..8].copy_from_slice(&words[0].to_le_bytes());
    output[8..16].copy_from_slice(&words[1].to_le_bytes());
    output[16..MAC].copy_from_slice(&*tail);
    output
}

#[cfg(test)]
fn copy_mac(body: &[u8], content_len: u16) -> Zeroizing<[u8; MAC]> {
    let scan_start = body.len().saturating_sub(MAC + 256);
    let relative = u64::from(content_len).wrapping_sub(u64::try_from(scan_start).unwrap());
    let secret_group = relative >> 3;
    let secret_offset = u8::try_from(relative & 7).unwrap();
    let mut words = Zeroizing::new([0u64; 4]);

    // Public 8-byte groups select a 32-byte window. Only public N determines
    // group count, addresses and tail zero filling; C is comparison data only.
    let groups = (body.len() - scan_start).div_ceil(8);
    for group_index in 0..groups {
        let start = scan_start + group_index * 8;
        let mut window = Zeroizing::new([0u64; 4]);
        if start.saturating_add(32) <= body.len() {
            for (word, chunk) in window.iter_mut().zip(body[start..start + 32].chunks_exact(8)) {
                *word = u64::from_le_bytes(chunk.try_into().unwrap());
            }
        } else {
            let take = body.len() - start;
            let mut padded = Zeroizing::new([0u8; 32]);
            padded[..take].copy_from_slice(&body[start..]);
            for (word, chunk) in window.iter_mut().zip(padded.chunks_exact(8)) {
                *word = u64::from_le_bytes(chunk.try_into().unwrap());
            }
        }
        let is_group = u64::try_from(group_index).unwrap().ct_eq(&secret_group);
        for (saved, current) in words.iter_mut().zip(window.iter()) {
            *saved = u64::conditional_select(saved, current, is_group);
        }
    }

    // Select a secret byte offset only through three fixed shifts. All source
    // words are read before any destination word is conditionally replaced.
    let mut shifted = Zeroizing::new([0u64; 4]);
    for (bit, shift) in [8u32, 16, 32].into_iter().enumerate() {
        for index in 0..4 {
            shifted[index] = if index < 3 {
                (words[index] >> shift) | (words[index + 1] << (64 - shift))
            } else {
                words[index] >> shift
            };
        }
        let use_shift = Choice::from((secret_offset >> bit) & 1);
        for index in 0..4 {
            words[index] = u64::conditional_select(&words[index], &shifted[index], use_shift);
        }
    }

    let tail = Zeroizing::new((words[2] as u32).to_le_bytes());
    let mut output = Zeroizing::new([0u8; MAC]);
    output[..8].copy_from_slice(&words[0].to_le_bytes());
    output[8..16].copy_from_slice(&words[1].to_le_bytes());
    output[16..MAC].copy_from_slice(&*tail);
    output
}

#[cfg(test)]
fn copy_mac_reference(body: &[u8], content_len: u16) -> Zeroizing<[u8; MAC]> {
    let start = u64::from(content_len);
    let end = start.wrapping_add(u64::try_from(MAC).unwrap());
    let scan_start = body.len().saturating_sub(MAC + 256);
    let mut rotated = Zeroizing::new([0u8; MAC]);
    let mut scratch = Zeroizing::new([0u8; MAC]);
    let mut started = Choice::from(0);
    let mut rotation = 0u8;
    for (position, byte) in body.iter().enumerate().skip(scan_start) {
        let public_index = (position - scan_start) % MAC;
        let public_position = u64::try_from(position).unwrap();
        let is_start = public_position.ct_eq(&start);
        started |= is_start;
        let before_end = end.ct_gt(&public_position);
        rotated[public_index] |= byte & mask(started & before_end);
        rotation |= u8::try_from(public_index).unwrap() & mask(is_start);
    }
    // Exactly five public rotations: 1,2,4,8,16, with public memory indices.
    for bit in 0..5 {
        let offset = 1usize << bit;
        let use_rotation = Choice::from((rotation >> bit) & 1);
        for index in 0..MAC {
            scratch[index] = u8::conditional_select(
                &rotated[index],
                &rotated[(index + offset) % MAC],
                use_rotation,
            );
        }
        rotated.copy_from_slice(&*scratch);
    }
    rotated
}


#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec::Vec;

    #[test]
    fn window_selection_matches_reference_at_public_boundaries() {
        let mut checked = 0usize;
        for len in (0..=600usize).chain([1024, 1040, 4096, 16384, 16400, 18416]) {
            let body: Vec<u8> = (0..len).map(|i| u8::try_from((i * 29 + 37) % 251).unwrap()).collect();
            for value in 0..=(len + 20) {
                let content_len = u16::try_from(value).unwrap();
                assert_eq!(&*copy_mac(&body, content_len), &*copy_mac_reference(&body, content_len),
                           "length={len} content_len={content_len}");
                checked += 1;
            }
            for content_len in [u16::MAX - 1, u16::MAX] {
                assert_eq!(&*copy_mac(&body, content_len), &*copy_mac_reference(&body, content_len),
                           "length={len} content_len={content_len}");
                checked += 1;
            }
        }
        assert!(checked > 200_000);
    }
}

#[cfg(test)]
mod grouped_mac_tests {
    use super::*;
    use alloc::vec::Vec;

    #[test]
    fn grouped_window_full_u16_domain_matches_reference() {
        let mut checked = 0usize;
        let mut residue_mask = 0u8;
        // Includes N=0/1/19/20, every mod-8 class, group boundaries,
        // partial windows, C<N, C=N, C>N, C<S and both maximum u16 values.
        for len in [
            0usize, 1, 2, 6, 7, 8, 19, 20, 31, 32, 63, 64, 65, 255, 256, 275, 276,
            277, 1024, 16384,
        ] {
            let before_length = checked;
            let body: Vec<u8> = (0..len)
                .map(|i| u8::try_from((i * 29 + 37) % 251).unwrap())
                .collect();
            for content_len in 0..=u16::MAX {
                assert_eq!(
                    &*copy_mac(&body, content_len),
                    &*copy_mac_reference(&body, content_len),
                    "length={len} content_len={content_len}"
                );
                checked += 1;
            }
            let checks_for_length = checked - before_length;
            assert_eq!(checks_for_length, 65_536, "length={len}");
            residue_mask |= 1u8 << (len % 8);
            std::eprintln!("grouped coverage: len={len}, checks={checks_for_length}");
        }
        assert_eq!(checked, 1_310_720);
        assert_eq!(residue_mask, u8::MAX, "all eight public length residues");
    }
}

#[cfg(test)]
mod record_mac_tests {
    use super::*;
    use alloc::vec::Vec;

    #[test]
    fn record_group_shape_and_every_actual_input_matches_general_extraction() {
        assert_eq!(record_group_count(96), 10);
        assert_eq!(record_group_count(276), 32);
        assert_eq!(record_group_count(18_416), 32);
        let padded = |len: usize, groups: usize| {
            let scan_start = len.saturating_sub(MAC + 256);
            (0..groups).filter(|group| scan_start + group * 8 + 32 > len).count()
        };
        assert_eq!((padded(96, 12), padded(96, 10)), (3, 1));
        assert_eq!((padded(18_416, 35), padded(18_416, 32)), (4, 1));
        assert_eq!(96 - 8 * 9, 24);
        assert_eq!(18_416 - (18_416 - 276 + 8 * 31), 28);

        let mut checked = 0usize;
        let mut underflow = 0usize;
        let mut zero_content = 0usize;
        for len in (32..=18_416usize).step_by(16) {
            let mut body: Vec<u8> = (0..len).map(|i| u8::try_from((i * 29 + 37) % 251).unwrap()).collect();
            for padding in 0..=255u8 {
                body[len - 1] = padding;
                let content_len = u16::try_from(len).unwrap()
                    .wrapping_sub(21)
                    .wrapping_sub(u16::from(padding));
                assert_eq!(&*copy_record_mac(&body, content_len), &*copy_mac(&body, content_len),
                           "length={len} padding={padding} content_len={content_len}");
                checked += 1;
                if len < 21 + usize::from(padding) {
                    underflow += 1;
                }
                if content_len == 0 {
                    zero_content += 1;
                }
            }
        }
        assert_eq!(checked, 294_400);
        assert_eq!(underflow, 1_984);
        assert_eq!(checked - underflow, 292_416);
        assert_eq!(zero_content, 16);
    }

    #[test]
    fn tdes_record_domain_matches_general_extraction() {
        assert_eq!(record_group_count(24), 1);
        assert_eq!(record_group_count(18_424), 32);
        let mut checked = 0usize;
        let mut underflow = 0usize;
        let mut zero_content = 0usize;
        for len in (24..=18_424usize).step_by(8) {
            let mut body: Vec<u8> = (0..len)
                .map(|i| u8::try_from((i * 29 + 37) % 251).unwrap())
                .collect();
            for padding in 0..=255u8 {
                body[len - 1] = padding;
                let content_len = u16::try_from(len)
                    .unwrap()
                    .wrapping_sub(21)
                    .wrapping_sub(u16::from(padding));
                assert_eq!(
                    &*copy_record_mac(&body, content_len),
                    &*copy_mac(&body, content_len),
                    "length={len} padding={padding} content_len={content_len}"
                );
                checked += 1;
                if len < 21 + usize::from(padding) {
                    underflow += 1;
                }
                if content_len == 0 {
                    zero_content += 1;
                }
            }
        }
        assert_eq!(checked, 589_056);
        assert_eq!(underflow, 4_096);
        assert_eq!(zero_content, 32);
    }
}

#[cfg(test)]
mod prefix_tests {
    use super::*;
    use alloc::vec::Vec;

    #[test]
    fn buffered_public_prefix_matches_reference() {
        let key = Key::new(&[0x5a; MAC]);
        let header = [0x41; AAD];
        let mut checked = 0usize;
        for len in (32..=600usize).chain([1024, 1040, 4096, 16384, 16400, 18416]) {
            let body: Vec<u8> = (0..len).map(|i| u8::try_from((i * 29 + 37) % 251).unwrap()).collect();
            for value in 0..=(len - MAC) {
                let content_len = u16::try_from(value).unwrap();
                assert_eq!(&*key.sign(&header, &body, content_len),
                           &*key.sign_reference(&header, &body, content_len),
                           "length={len} content_len={content_len}");
                checked += 1;
            }
            for content_len in [u16::MAX - 1, u16::MAX] {
                assert_eq!(&*key.sign(&header, &body, content_len),
                           &*key.sign_reference(&header, &body, content_len),
                           "length={len} content_len={content_len}");
                checked += 1;
            }
        }
        assert!(checked > 200_000);
    }
}




#[cfg(test)]
mod tail_tests {
    use super::*;
    use alloc::vec::Vec;
    use aws_lc_rs::hmac;

    fn oracle_body(content_len: usize) -> (Vec<u8>, [u8; AAD]) {
        let padding = 16 - ((content_len + MAC) % 16);
        let mut body: Vec<u8> = (0..content_len).map(|i| u8::try_from((i * 29 + 37) % 251).unwrap()).collect();
        body.extend_from_slice(&[0u8; MAC]);
        body.extend(std::iter::repeat_n(u8::try_from(padding - 1).unwrap(), padding));
        let mut header = [0u8; AAD];
        header[8] = 23;
        header[9..11].copy_from_slice(&[3, 3]);
        header[11..].copy_from_slice(&u16::try_from(content_len).unwrap().to_be_bytes());
        (body, header)
    }

    fn oracle_sign(header: &[u8; AAD], body: &[u8], content_len: usize) -> [u8; MAC] {
        let key = hmac::Key::new(hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY, &[0x5a; MAC]);
        let mut context = hmac::Context::with_key(&key);
        context.update(header);
        context.update(&body[..content_len]);
        context.sign().as_ref().try_into().unwrap()
    }

    #[test]
    fn simple_hmac_oracle_covers_every_mod64_and_large_boundaries() {
        let key = Key::new(&[0x5a; MAC]);
        for content_len in (0..=127usize).chain([255, 256, 511, 512, 1023, 1024, 16383, 16384]) {
            let (body, header) = oracle_body(content_len);
            assert_eq!(&*key.sign(&header, &body, u16::try_from(content_len).unwrap()),
                       &oracle_sign(&header, &body, content_len), "content_len={content_len}");
        }
    }


    #[test]
    fn separator_matches_independent_end_comparisons_across_blocks() {
        for (tail_start, expected_checks) in [
            (0u64, 102_720usize),
            (64u64, 82_176usize),
            (128u64, 61_632usize),
        ] {
            let first_block = usize::try_from(tail_start).unwrap() / HASH_BLOCK;
            let mut checked = 0usize;
            for message_len in 0..=320u64 {
                let mut separator = 0x80
                    & mask(message_len.ct_gt(&tail_start) | tail_start.ct_eq(&message_len));
                for index in first_block..5usize {
                    for offset in 0..HASH_BLOCK {
                        let position = u64::try_from(index * HASH_BLOCK + offset).unwrap();
                        let original = u8::try_from(position & 0xff).unwrap() ^ 0x5a;
                        let is_data = message_len.ct_gt(&position);
                        let is_padding = position.ct_eq(&message_len);
                        let expected =
                            (original & mask(is_data)) | (0x80 & mask(is_padding));
                        let in_bounds = mask(is_data);
                        let actual = (original & in_bounds) | (separator & !in_bounds);
                        separator &= in_bounds;
                        assert_eq!(
                            actual, expected,
                            "message_len={message_len} index={index} offset={offset}"
                        );
                        checked += 1;
                    }
                }
            }
            assert_eq!(checked, expected_checks, "tail_start={tail_start}");
            std::eprintln!("separator coverage: tail_start={tail_start}, checks={checked}");
        }
    }



    #[test]
    fn bounded_tail_mask_full_u16_domain_matches_reference() {
        let key = Key::new(&[0x5a; MAC]);
        let header = [0x41; AAD];
        let mut checked = 0usize;
        for len in [32usize, 96, 1056, 16384] {
            let body: Vec<u8> = (0..len).map(|i| u8::try_from((i * 29 + 37) % 251).unwrap()).collect();
            for content_len in 0..=u16::MAX {
                assert_eq!(&*key.sign(&header, &body, content_len),
                           &*key.sign_reference(&header, &body, content_len),
                           "length={len} content_len={content_len}");
                checked += 1;
            }
        }
        assert_eq!(checked, 262_144);
    }

    #[test]
    fn word_tail_synthesis_boundaries_match_reference() {
        let key = Key::new(&[0x5a; MAC]);
        let header = [0x41; AAD];
        let lengths = [32usize, 96, 320, 336, 384, 400, 1024, 1040, 1056, 16384, 16416];
        let content_values = [
            0u16, 1, 2, 3, 4, 5, 6, 7, 42, 43, 50, 51, 52, 53, 54, 55, 56, 63, 64, 65,
            127, 128, 255, 256, 511, 512, 1023, 1024, 16383, 16384, 65534, 65535,
        ];
        let mut checked = 0usize;
        let mut remainder_mask = 0u8;
        let mut special_mod64_mask = 0u8;
        let mut prefix_mask = 0u8;
        let mut tail5 = false;
        let mut tail6 = false;
        for len in lengths {
            let body: Vec<u8> = (0..len).map(|i| u8::try_from((i * 29 + 37) % 251).unwrap()).collect();
            let min_content = len.saturating_sub(MAC + 256);
            let public_prefix_blocks = (AAD + min_content) / HASH_BLOCK;
            prefix_mask |= 1u8 << public_prefix_blocks.min(2);
            let max_blocks = (len + 1).div_ceil(HASH_BLOCK);
            let tail_blocks = max_blocks - public_prefix_blocks;
            tail5 |= tail_blocks == 5;
            tail6 |= tail_blocks == 6;
            for content_len in content_values {
                assert_eq!(&*key.sign(&header, &body, content_len),
                           &*key.sign_reference(&header, &body, content_len),
                           "length={len} content_len={content_len}");
                checked += 1;
                let message_len = u32::from(content_len) + 13;
                remainder_mask |= 1u8 << (message_len & 7);
                special_mod64_mask |= match message_len % 64 {
                    55 => 1,
                    56 => 2,
                    63 => 4,
                    0 => 8,
                    _ => 0,
                };
            }
        }
        assert_eq!(checked, lengths.len() * content_values.len());
        assert!(checked > 300);
        assert_eq!(remainder_mask, u8::MAX);
        assert_eq!(special_mod64_mask, 15);
        assert_eq!(prefix_mask, 7);
        assert!(tail5 && tail6);
    }
}

#[cfg(test)]
fn diagnostic_padding(body: &[u8]) -> Choice {
    verify_padding(body)
}

#[cfg(test)]
fn padding_reference(body: &[u8]) -> Choice {
    let candidates = (body.len() - MAC).min(256);
    let last = body[body.len() - 1];
    let mut mismatch = 0u8;
    for offset in 0..candidates {
        let offset = u16::try_from(offset).expect("public padding offset <=255");
        let required = !offset.ct_gt(&u16::from(last));
        mismatch |= (body[body.len() - 1 - usize::from(offset)] ^ last) & mask(required);
    }
    let fits = u16::try_from(candidates)
        .expect("public candidate count <=256")
        .ct_gt(&u16::from(last));
    fits & mismatch.ct_eq(&0)
}

#[cfg(test)]
mod padding_tests {
    use super::*;
    use alloc::vec::Vec;

    fn body_with_padding(len: usize, padding: u8) -> Vec<u8> {
        let mut body: Vec<u8> = (0..len).map(|i| u8::try_from((i * 29 + 37) % 251).unwrap()).collect();
        for offset in 0..=usize::from(padding) {
            if offset < len { body[len - 1 - offset] = padding; }
        }
        body
    }

    #[test]
    fn candidate_matches_reference_for_lengths_padding_and_corruption() {
        for len in (32..=300usize).chain([1024, 4096, 16384, 18416]) {
            for padding in 0..=255u8 {
                let body = body_with_padding(len, padding);
                assert_eq!(diagnostic_padding(&body).unwrap_u8(), padding_reference(&body).unwrap_u8(),
                           "len={len} padding={padding}");
                for offset in [0usize, usize::from(padding)] {
                    let mut corrupted = body.clone();
                    if offset < len { corrupted[len - 1 - offset] ^= 1; }
                    assert_eq!(diagnostic_padding(&corrupted).unwrap_u8(), padding_reference(&corrupted).unwrap_u8(),
                               "len={len} padding={padding} offset={offset}");
                }
            }
        }
    }

    #[test]
    fn every_padding_byte_rejects_when_corrupted() {
        let len = 276usize;
        for padding in 0..=255u8 {
            let body = body_with_padding(len, padding);
            assert_eq!(diagnostic_padding(&body).unwrap_u8(), 1, "valid padding={padding}");
            assert_eq!(padding_reference(&body).unwrap_u8(), 1, "valid reference padding={padding}");
            for offset in 1..=usize::from(padding) {
                let mut corrupted = body.clone();
                corrupted[len - 1 - offset] ^= 1;
                assert_eq!(diagnostic_padding(&corrupted).unwrap_u8(), 0,
                           "padding={padding} offset={offset}");
                assert_eq!(padding_reference(&corrupted).unwrap_u8(), 0,
                           "reference padding={padding} offset={offset}");
            }
        }
    }
}


    #[test]
    fn bounded_mask_covers_the_entire_byte_domain() {
        for padding in 0..=255u8 {
            for offset in 0..=255u8 {
                let delta = i32::from(padding) - i32::from(offset);
                let required = ((!delta) >> 31).to_ne_bytes()[0];
                let expected = if offset <= padding { 0xff } else { 0x00 };
                assert_eq!(required, expected, "padding={padding} offset={offset}");
            }
        }
    }


#[cfg(test)]
mod zero_input_tail_tests {
    use super::*;
    use alloc::vec::Vec;

    #[test]
    fn public_zero_tail_matches_byte_reference_for_every_u16_length() {
        let key = Key::new(&[0x5a; MAC]);
        let header = [0x41; AAD];
        let mut checked = 0usize;
        // Covers AES/3DES zero-input blocks, exact content bound, prefix paths,
        // impossible secret lengths and wrapping padding-underflow values.
        for len in [64usize, 128, 136, 192, 320, 16384] {
            let body: Vec<u8> = (0..len).map(|i| ((i * 29 + 37) % 251) as u8).collect();
            for content_len in 0..=u16::MAX {
                assert_eq!(&*key.sign(&header, &body, content_len),
                           &*key.sign_reference(&header, &body, content_len),
                           "len={len}, content_len={content_len}");
                checked += 1;
            }
        }
        assert_eq!(checked, 393_216);
        std::eprintln!("zero-input-tail byte-reference comparisons: {checked}");
    }
}


#[cfg(test)]
mod padding8_tests {
    use super::*;

    #[test]
    fn every_packed_lane_matches_original_bounded_byte_mask() {
        for last in 0..=255u8 {
            for start in (0..=248u8).step_by(8) {
                let actual = padding_mask8(last, start).to_le_bytes();
                for (lane, mask) in actual.into_iter().enumerate() {
                    let offset = u16::from(start) + u16::try_from(7 - lane).unwrap();
                    let delta = i32::from(last) - i32::from(offset);
                    assert_eq!(mask, ((!delta) >> 31).to_ne_bytes()[0]);
                }
            }
        }
    }

    #[test]
    fn all_short_3des_public_bodies_match_original_reference() {
        use alloc::vec::Vec;
        for len in 21..32usize {
            for last in 0..=255u8 {
                let mut body: Vec<u8> = (0..len).map(|i| ((i * 29 + 37) % 251) as u8).collect();
                for offset in 0..=usize::from(last).min(len - 1) { body[len - 1 - offset] = last; }
                assert_eq!(verify_padding(&body).unwrap_u8(), padding_reference(&body).unwrap_u8());
                for offset in 0..len {
                    body[len - 1 - offset] ^= 1;
                    assert_eq!(verify_padding(&body).unwrap_u8(), padding_reference(&body).unwrap_u8());
                    body[len - 1 - offset] ^= 1;
                }
            }
        }
    }
}
