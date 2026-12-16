// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Minimal SHA-224 for Trojan's lower-case hexadecimal authentication key.

use zeroize::Zeroizing;

const INITIAL_STATE: [u32; 8] = [
    0xc105_9ed8,
    0x367c_d507,
    0x3070_dd17,
    0xf70e_5939,
    0xffc0_0b31,
    0x6858_1511,
    0x64f9_8fa7,
    0xbefa_4fa4,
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

const HEX: &[u8; 16] = b"0123456789abcdef";

pub(crate) fn hex_digest(input: &[u8]) -> [u8; 56] {
    let mut state = INITIAL_STATE;
    let (blocks, remainder) = input.as_chunks::<64>();
    for block in blocks {
        compress(&mut state, block);
    }
    let mut tail = Zeroizing::new([0_u8; 128]);
    if let Some(prefix) = tail.get_mut(..remainder.len()) {
        prefix.copy_from_slice(remainder);
    }
    if let Some(marker) = tail.get_mut(remainder.len()) {
        *marker = 0x80;
    }
    let tail_len = if remainder.len() < 56 { 64 } else { 128 };
    let bit_len = u64::try_from(input.len())
        .unwrap_or(u64::MAX)
        .wrapping_mul(8);
    if let Some(len_slot) = tail.get_mut(tail_len - 8..tail_len) {
        len_slot.copy_from_slice(&bit_len.to_be_bytes());
    }
    if let Some(tail_slice) = tail.get(..tail_len) {
        let (tail_blocks, _) = tail_slice.as_chunks::<64>();
        for block in tail_blocks {
            compress(&mut state, block);
        }
    }

    let mut digest = Zeroizing::new([0_u8; 28]);
    let (digest_words, _) = digest.as_chunks_mut::<4>();
    for (chunk, word) in digest_words.iter_mut().zip(state.iter().take(7)) {
        *chunk = word.to_be_bytes();
    }
    let mut output = [0_u8; 56];
    let (out_pairs, _) = output.as_chunks_mut::<2>();
    for (pair, byte) in out_pairs.iter_mut().zip(digest.iter().copied()) {
        pair[0] = HEX.get(usize::from(byte >> 4)).copied().unwrap_or(b'0');
        pair[1] = HEX.get(usize::from(byte & 0x0f)).copied().unwrap_or(b'0');
    }
    output
}

fn compress(state: &mut [u32; 8], block: &[u8; 64]) {
    let mut schedule = [0_u32; 64];
    let (words, _) = block.as_chunks::<4>();
    for (slot, &word) in schedule.iter_mut().zip(words) {
        *slot = u32::from_be_bytes(word);
    }
    for index in 16..64 {
        let w15 = schedule.get(index - 15).copied().unwrap_or(0);
        let w2 = schedule.get(index - 2).copied().unwrap_or(0);
        let w16 = schedule.get(index - 16).copied().unwrap_or(0);
        let w7 = schedule.get(index - 7).copied().unwrap_or(0);
        let sigma0 = w15.rotate_right(7) ^ w15.rotate_right(18) ^ (w15 >> 3);
        let sigma1 = w2.rotate_right(17) ^ w2.rotate_right(19) ^ (w2 >> 10);
        if let Some(slot) = schedule.get_mut(index) {
            *slot = w16
                .wrapping_add(sigma0)
                .wrapping_add(w7)
                .wrapping_add(sigma1);
        }
    }

    let [
        mut word_a,
        mut word_b,
        mut word_c,
        mut word_d,
        mut word_e,
        mut word_f,
        mut word_g,
        mut word_h,
    ] = *state;
    for (&constant, &word) in ROUND_CONSTANTS.iter().zip(&schedule) {
        let sum1 = word_e.rotate_right(6) ^ word_e.rotate_right(11) ^ word_e.rotate_right(25);
        let choose = (word_e & word_f) ^ (!word_e & word_g);
        let temporary1 = word_h
            .wrapping_add(sum1)
            .wrapping_add(choose)
            .wrapping_add(constant)
            .wrapping_add(word);
        let sum0 = word_a.rotate_right(2) ^ word_a.rotate_right(13) ^ word_a.rotate_right(22);
        let majority = (word_a & word_b) ^ (word_a & word_c) ^ (word_b & word_c);
        let temporary2 = sum0.wrapping_add(majority);
        word_h = word_g;
        word_g = word_f;
        word_f = word_e;
        word_e = word_d.wrapping_add(temporary1);
        word_d = word_c;
        word_c = word_b;
        word_b = word_a;
        word_a = temporary1.wrapping_add(temporary2);
    }
    for (target, value) in state.iter_mut().zip([
        word_a, word_b, word_c, word_d, word_e, word_f, word_g, word_h,
    ]) {
        *target = target.wrapping_add(value);
    }
}

#[cfg(test)]
mod tests {
    use crate::sha224::hex_digest;

    const ABC_SHA224: &[u8; 56] = b"23097d223405d8228642a477bda255b32aadbce4bda0b3f7e36c9da7";

    #[test]
    fn sha224_covers_empty_multi_block_and_standard_vectors() {
        assert_eq!(
            hex_digest(b""),
            *b"d14a028c2a3a2bc9476102bb288234c415a2b01f828ea62ac5b3e42f"
        );
        assert_eq!(hex_digest(b"abc"), *ABC_SHA224);
        assert_eq!(
            hex_digest(b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"),
            *b"75388b16512776cc5dba5da1fd890150b0c6455cb4f58b1952522525"
        );
        assert_eq!(
            hex_digest(b"abcdefghbcdefghicdefghijdefghijkefghijklfghijklmghijklmnhijklmnoijklmnopjklmnopqklmnopqrlmnopqrsmnopqrstnopqrstu"),
            *b"c97ca9a559850ce97a04a96def6d99a9e0e0e2ab14e6b8df265fc0b3"
        );
    }
}
