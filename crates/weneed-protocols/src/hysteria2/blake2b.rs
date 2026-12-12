// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Pure-Rust unkeyed RFC 7693 BLAKE2b-256 implementation for Hysteria 2 Salamander.

const IV: [u64; 8] = [
    0x6a09_e667_f3bc_c908,
    0xbb67_ae85_84ca_a73b,
    0x3c6e_f372_fe94_f82b,
    0xa54f_f53a_5f1d_36f1,
    0x510e_527f_ade6_82d1,
    0x9b05_688c_2b3e_6c1f,
    0x1f83_d9ab_fb41_bd6b,
    0x5be0_cd19_137e_2179,
];

const SIGMA: [[usize; 16]; 10] = [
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

#[inline]
const fn g(
    mut va: u64,
    mut vb: u64,
    mut vc: u64,
    mut vd: u64,
    mx: u64,
    my: u64,
) -> (u64, u64, u64, u64) {
    va = va.wrapping_add(vb).wrapping_add(mx);
    vd = (vd ^ va).rotate_right(32);
    vc = vc.wrapping_add(vd);
    vb = (vb ^ vc).rotate_right(24);
    va = va.wrapping_add(vb).wrapping_add(my);
    vd = (vd ^ va).rotate_right(16);
    vc = vc.wrapping_add(vd);
    vb = (vb ^ vc).rotate_right(63);
    (va, vb, vc, vd)
}

#[inline]
fn msg_word(m: &[u64; 16], idx: usize) -> u64 {
    m.get(idx).copied().unwrap_or(0)
}

#[inline]
fn split_u128_words(val: u128) -> (u64, u64) {
    let bytes = val.to_le_bytes();
    let lo = u64::from_le_bytes([
        bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
    ]);
    let hi = u64::from_le_bytes([
        bytes[8], bytes[9], bytes[10], bytes[11], bytes[12], bytes[13], bytes[14], bytes[15],
    ]);
    (lo, hi)
}

fn compress(h: &mut [u64; 8], block: &[u8; 128], t0: u64, t1: u64, last: bool) {
    let mut m = [0u64; 16];
    let (word_chunks, _) = block.as_chunks::<8>();
    for (slot, &chunk) in m.iter_mut().zip(word_chunks) {
        *slot = u64::from_le_bytes(chunk);
    }
    let mut v = [0u64; 16];
    v[..8].copy_from_slice(h);
    v[8..].copy_from_slice(&IV);
    v[12] ^= t0;
    v[13] ^= t1;
    if last {
        v[14] = !v[14];
    }

    for s in SIGMA.into_iter().chain([SIGMA[0], SIGMA[1]]) {
        (v[0], v[4], v[8], v[12]) =
            g(v[0], v[4], v[8], v[12], msg_word(&m, s[0]), msg_word(&m, s[1]));
        (v[1], v[5], v[9], v[13]) =
            g(v[1], v[5], v[9], v[13], msg_word(&m, s[2]), msg_word(&m, s[3]));
        (v[2], v[6], v[10], v[14]) =
            g(v[2], v[6], v[10], v[14], msg_word(&m, s[4]), msg_word(&m, s[5]));
        (v[3], v[7], v[11], v[15]) =
            g(v[3], v[7], v[11], v[15], msg_word(&m, s[6]), msg_word(&m, s[7]));
        (v[0], v[5], v[10], v[15]) =
            g(v[0], v[5], v[10], v[15], msg_word(&m, s[8]), msg_word(&m, s[9]));
        (v[1], v[6], v[11], v[12]) =
            g(v[1], v[6], v[11], v[12], msg_word(&m, s[10]), msg_word(&m, s[11]));
        (v[2], v[7], v[8], v[13]) =
            g(v[2], v[7], v[8], v[13], msg_word(&m, s[12]), msg_word(&m, s[13]));
        (v[3], v[4], v[9], v[14]) =
            g(v[3], v[4], v[9], v[14], msg_word(&m, s[14]), msg_word(&m, s[15]));
    }

    for ((h_word, &lo), &hi) in h.iter_mut().zip(v.iter()).zip(v.iter().skip(8)) {
        *h_word ^= lo ^ hi;
    }
}

/// Computes unkeyed RFC 7693 BLAKE2b-256 (`outlen = 32`).
#[must_use]
pub fn blake2b_256(data: &[u8]) -> [u8; 32] {
    let mut h = IV;
    // Fanout=1, depth=1, digest length=32 bytes (0x0101_0020).
    h[0] ^= 0x0101_0020;

    let mut t: u128 = 0;
    let mut rest = data;
    while rest.len() > 128 {
        let Some((block, tail)) = rest.split_first_chunk::<128>() else {
            break;
        };
        t = t.wrapping_add(128);
        let (t0, t1) = split_u128_words(t);
        compress(&mut h, block, t0, t1, false);
        rest = tail;
    }

    let mut last_block = [0u8; 128];
    if let Some(dst) = last_block.get_mut(..rest.len()) {
        dst.copy_from_slice(rest);
    }
    t = t.wrapping_add(rest.len() as u128);
    let (t0, t1) = split_u128_words(t);
    compress(&mut h, &last_block, t0, t1, true);

    let mut out = [0u8; 32];
    for (chunk, &word) in out.as_chunks_mut::<8>().0.iter_mut().zip(h.iter()) {
        chunk.copy_from_slice(&word.to_le_bytes());
    }
    out
}

#[cfg(test)]
mod tests {
    use super::blake2b_256;

    #[test]
    fn rfc7693_blake2b_256_vectors() {
        let empty = blake2b_256(b"");
        assert_eq!(
            empty,
            [
                0x0e, 0x57, 0x51, 0xc0, 0x26, 0xe5, 0x43, 0xb2, 0xe8, 0xab, 0x2e, 0xb0, 0x60,
                0x99, 0xda, 0xa1, 0xd1, 0xe5, 0xdf, 0x47, 0x77, 0x8f, 0x77, 0x87, 0xfa, 0xab,
                0x45, 0xcd, 0xf1, 0x2f, 0xe3, 0xa8,
            ]
        );
        let abc = blake2b_256(b"abc");
        assert_eq!(
            abc,
            [
                0xbd, 0xdd, 0x81, 0x3c, 0x63, 0x42, 0x39, 0x72, 0x31, 0x71, 0xef, 0x3f, 0xee,
                0x98, 0x57, 0x9b, 0x94, 0x96, 0x4e, 0x3b, 0xb1, 0xcb, 0x3e, 0x42, 0x72, 0x62,
                0xc8, 0xc0, 0x68, 0xd5, 0x23, 0x19,
            ]
        );
        let mut seq = [0u8; 256];
        for (i, b) in seq.iter_mut().enumerate() {
            *b = u8::try_from(i).unwrap();
        }
        let d256 = blake2b_256(&seq);
        assert_eq!(d256.len(), 32);
        assert_ne!(d256, [0u8; 32]);
    }
}
