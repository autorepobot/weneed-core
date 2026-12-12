// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

// RFC 1321 MD5, kept private because AnyTLS only uses it for padding-scheme
// fingerprints. MD5 is not used for authentication or cryptographic integrity.

const SHIFTS: [u32; 64] = [
    7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 5, 9, 14, 20, 5, 9, 14, 20, 5, 9,
    14, 20, 5, 9, 14, 20, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 6, 10, 15,
    21, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21,
];

const CONSTANTS: [u32; 64] = [
    0xd76a_a478,
    0xe8c7_b756,
    0x2420_70db,
    0xc1bd_ceee,
    0xf57c_0faf,
    0x4787_c62a,
    0xa830_4613,
    0xfd46_9501,
    0x6980_98d8,
    0x8b44_f7af,
    0xffff_5bb1,
    0x895c_d7be,
    0x6b90_1122,
    0xfd98_7193,
    0xa679_438e,
    0x49b4_0821,
    0xf61e_2562,
    0xc040_b340,
    0x265e_5a51,
    0xe9b6_c7aa,
    0xd62f_105d,
    0x0244_1453,
    0xd8a1_e681,
    0xe7d3_fbc8,
    0x21e1_cde6,
    0xc337_07d6,
    0xf4d5_0d87,
    0x455a_14ed,
    0xa9e3_e905,
    0xfcef_a3f8,
    0x676f_02d9,
    0x8d2a_4c8a,
    0xfffa_3942,
    0x8771_f681,
    0x6d9d_6122,
    0xfde5_380c,
    0xa4be_ea44,
    0x4bde_cfa9,
    0xf6bb_4b60,
    0xbebf_bc70,
    0x289b_7ec6,
    0xeaa1_27fa,
    0xd4ef_3085,
    0x0488_1d05,
    0xd9d4_d039,
    0xe6db_99e5,
    0x1fa2_7cf8,
    0xc4ac_5665,
    0xf429_2244,
    0x432a_ff97,
    0xab94_23a7,
    0xfc93_a039,
    0x655b_59c3,
    0x8f0c_cc92,
    0xffef_f47d,
    0x8584_5dd1,
    0x6fa8_7e4f,
    0xfe2c_e6e0,
    0xa301_4314,
    0x4e08_11a1,
    0xf753_7e82,
    0xbd3a_f235,
    0x2ad7_d2bb,
    0xeb86_d391,
];

pub(crate) fn md5(input: &[u8]) -> [u8; 16] {
    let mut state = [0x6745_2301, 0xefcd_ab89, 0x98ba_dcfe, 0x1032_5476];
    let (blocks, remainder) = input.as_chunks::<64>();
    for chunk in blocks {
        compress(&mut state, chunk);
    }

    let mut final_blocks = [0_u8; 128];
    if let Some((prefix, rest)) = final_blocks.split_at_mut_checked(remainder.len()) {
        prefix.copy_from_slice(remainder);
        if let Some(first) = rest.first_mut() {
            *first = 0x80;
        }
    }
    let bit_len = (input.len() as u64).wrapping_mul(8);
    let block_count = if remainder.len() < 56 { 1 } else { 2 };
    let (final_chunks, _) = final_blocks.as_chunks_mut::<64>();
    if let Some(last_block) = final_chunks.get_mut(block_count - 1) {
        let (_, tail) = last_block.split_at_mut(56);
        tail.copy_from_slice(&bit_len.to_le_bytes());
    }
    for chunk in final_chunks.iter().take(block_count) {
        compress(&mut state, chunk);
    }

    let mut digest = [0_u8; 16];
    let (digest_words, _) = digest.as_chunks_mut::<4>();
    for (word, output) in state.into_iter().zip(digest_words) {
        *output = word.to_le_bytes();
    }
    digest
}

#[allow(
    clippy::many_single_char_names,
    reason = "RFC 1321 MD5 working variables a, b, c, d, f match the specification for auditability"
)]
fn compress(state: &mut [u32; 4], block: &[u8; 64]) {
    let mut words = [0_u32; 16];
    let (word_chunks, _) = block.as_chunks::<4>();
    for (word, bytes) in words.iter_mut().zip(word_chunks) {
        *word = u32::from_le_bytes(*bytes);
    }

    let [mut a, mut b, mut c, mut d] = *state;
    for (index, (&constant, shift)) in CONSTANTS.iter().zip(SHIFTS).enumerate() {
        let (f, word_index) = match index {
            0..=15 => ((b & c) | (!b & d), index),
            16..=31 => ((d & b) | (!d & c), (5 * index + 1) % 16),
            32..=47 => (b ^ c ^ d, (3 * index + 5) % 16),
            _ => (c ^ (b | !d), (7 * index) % 16),
        };
        let word = words.get(word_index).copied().unwrap_or(0);
        let next = a.wrapping_add(f).wrapping_add(constant).wrapping_add(word);
        a = d;
        d = c;
        c = b;
        b = b.wrapping_add(next.rotate_left(shift));
    }

    state[0] = state[0].wrapping_add(a);
    state[1] = state[1].wrapping_add(b);
    state[2] = state[2].wrapping_add(c);
    state[3] = state[3].wrapping_add(d);
}

pub(crate) fn lower_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut output = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        output.push(char::from(HEX.get(usize::from(byte >> 4)).copied().unwrap_or(b'0')));
        output.push(char::from(HEX.get(usize::from(byte & 0x0f)).copied().unwrap_or(b'0')));
    }
    output
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc_1321_test_vectors() {
        let vectors = [
            ("", "d41d8cd98f00b204e9800998ecf8427e"),
            ("a", "0cc175b9c0f1b6a831c399e269772661"),
            ("abc", "900150983cd24fb0d6963f7d28e17f72"),
            ("message digest", "f96b697d7cb7938d525a2f31aaf161d0"),
            (
                "abcdefghijklmnopqrstuvwxyz",
                "c3fcd3d76192e4007dfb496cca67e13b",
            ),
            (
                "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789",
                "d174ab98d277d9f5a5611c2c9f419d9f",
            ),
            (
                "12345678901234567890123456789012345678901234567890123456789012345678901234567890",
                "57edf4a22be3c955ac49da2e2107b67a",
            ),
        ];

        for (input, expected) in vectors {
            assert_eq!(lower_hex(&md5(input.as_bytes())), expected, "{input}");
        }
    }

    #[test]
    fn padding_block_boundaries_match_independent_vectors() {
        let vectors = [
            (55, "ef1772b6dff9a122358552954ad0df65"),
            (56, "3b0c8ac703f828b04c6c197006d17218"),
            (63, "b06521f39153d618550606be297466d5"),
            (64, "014842d480b571495a4a0363793f7367"),
        ];
        for (len, expected) in vectors {
            assert_eq!(lower_hex(&md5(&vec![b'a'; len])), expected, "len={len}");
        }
    }
}
