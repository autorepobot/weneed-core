// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Minimal SHA-1 used only for Xray's legacy short VLESS-ID derivation.
//!
//! This is compatibility hashing, not a cryptographic authentication API.

pub(crate) fn digest(input: &[u8]) -> [u8; 20] {
    let bit_length = u64::try_from(input.len())
        .unwrap_or(u64::MAX)
        .wrapping_mul(8);
    let mut padded = Vec::with_capacity(input.len().saturating_add(72));
    padded.extend_from_slice(input);
    padded.push(0x80);
    while padded.len() % 64 != 56 {
        padded.push(0);
    }
    padded.extend_from_slice(&bit_length.to_be_bytes());

    let mut state = [
        0x6745_2301_u32,
        0xefcd_ab89,
        0x98ba_dcfe,
        0x1032_5476,
        0xc3d2_e1f0,
    ];
    let (chunks, _) = padded.as_chunks::<64>();
    for chunk in chunks {
        compress(&mut state, chunk);
    }

    let mut output = [0_u8; 20];
    let (out_words, _) = output.as_chunks_mut::<4>();
    for (destination, word) in out_words.iter_mut().zip(state) {
        *destination = word.to_be_bytes();
    }
    output
}

fn compress(state: &mut [u32; 5], chunk: &[u8; 64]) {
    let mut schedule = [0_u32; 80];
    let (words, _) = chunk.as_chunks::<4>();
    for (slot, &word) in schedule.iter_mut().zip(words) {
        *slot = u32::from_be_bytes(word);
    }
    for index in 16..80 {
        let w3 = schedule.get(index - 3).copied().unwrap_or(0);
        let w8 = schedule.get(index - 8).copied().unwrap_or(0);
        let w14 = schedule.get(index - 14).copied().unwrap_or(0);
        let w16 = schedule.get(index - 16).copied().unwrap_or(0);
        if let Some(slot) = schedule.get_mut(index) {
            *slot = (w3 ^ w8 ^ w14 ^ w16).rotate_left(1);
        }
    }

    let [mut word_a, mut word_b, mut word_c, mut word_d, mut word_e] = *state;
    for (round, &word) in schedule.iter().enumerate() {
        let (function, constant) = match round {
            0..=19 => ((word_b & word_c) | ((!word_b) & word_d), 0x5a82_7999),
            20..=39 => (word_b ^ word_c ^ word_d, 0x6ed9_eba1),
            40..=59 => (
                (word_b & word_c) | (word_b & word_d) | (word_c & word_d),
                0x8f1b_bcdc,
            ),
            _ => (word_b ^ word_c ^ word_d, 0xca62_c1d6),
        };
        let next = word_a
            .rotate_left(5)
            .wrapping_add(function)
            .wrapping_add(word_e)
            .wrapping_add(constant)
            .wrapping_add(word);
        word_e = word_d;
        word_d = word_c;
        word_c = word_b.rotate_left(30);
        word_b = word_a;
        word_a = next;
    }

    state[0] = state[0].wrapping_add(word_a);
    state[1] = state[1].wrapping_add(word_b);
    state[2] = state[2].wrapping_add(word_c);
    state[3] = state[3].wrapping_add(word_d);
    state[4] = state[4].wrapping_add(word_e);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn matches_standard_sha1_vectors() {
        assert_eq!(
            digest(b""),
            [
                0xda, 0x39, 0xa3, 0xee, 0x5e, 0x6b, 0x4b, 0x0d, 0x32, 0x55, 0xbf, 0xef, 0x95, 0x60,
                0x18, 0x90, 0xaf, 0xd8, 0x07, 0x09,
            ]
        );
        assert_eq!(
            digest(b"abc"),
            [
                0xa9, 0x99, 0x3e, 0x36, 0x47, 0x06, 0x81, 0x6a, 0xba, 0x3e, 0x25, 0x71, 0x78, 0x50,
                0xc2, 0x6c, 0x9c, 0xd0, 0xd8, 0x9d,
            ]
        );
        assert_eq!(
            digest(b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"),
            [
                0x84, 0x98, 0x3e, 0x44, 0x1c, 0x3b, 0xd2, 0x6e, 0xba, 0xae, 0x4a, 0xa1, 0xf9, 0x51,
                0x29, 0xe5, 0xe5, 0x46, 0x70, 0xf1,
            ]
        );
    }
}
