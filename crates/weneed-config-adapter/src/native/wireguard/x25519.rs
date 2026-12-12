// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! RFC 7748 X25519 field arithmetic, public key derivation, and strict Base64 key validation.

use base64ct::{Base64, Encoding};

use super::super::invalid;
use crate::ConfigError;

pub(super) const RFC7748_LOW_ORDER_POINTS: [[u8; 32]; 7] = [
    [0; 32],
    [
        1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        0, 0,
    ],
    [
        0xe0, 0xeb, 0x7a, 0x7c, 0x3b, 0x41, 0xb8, 0xae, 0x16, 0x56, 0xe3, 0xaf, 0xf1, 0x9f, 0xc4,
        0x6a, 0xda, 0x09, 0x8d, 0xeb, 0x9c, 0x32, 0xb1, 0xfd, 0x86, 0x62, 0x05, 0x16, 0x5f, 0x49,
        0xb8, 0x00,
    ],
    [
        0x5f, 0x9c, 0x95, 0xbc, 0xa3, 0x50, 0x8c, 0x24, 0xb1, 0xd0, 0xb1, 0x55, 0x9c, 0x83, 0xef,
        0x5b, 0x04, 0x44, 0x5c, 0xc4, 0x58, 0x1c, 0x8e, 0x86, 0xd8, 0x22, 0x4e, 0xdd, 0xd0, 0x9f,
        0x11, 0x57,
    ],
    [
        0xec, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0x7f,
    ],
    [
        0xed, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0x7f,
    ],
    [
        0xee, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0x7f,
    ],
];


pub(super) fn decode_strict_base64_32(
    raw: &str,
    path: &str,
    _label: &str,
) -> Result<[u8; 32], ConfigError> {
    let decoded = Base64::decode_vec(raw)
        .map_err(|_| invalid(path, "must be strict standard Base64 encoding"))?;
    let Ok(arr): Result<[u8; 32], _> = decoded.try_into() else {
        return Err(invalid(path, "must decode to exact 32 bytes"));
    };
    Ok(arr)
}

#[must_use]
pub(super) fn is_all_zero(bytes: &[u8; 32]) -> bool {
    let mut acc = 0u8;
    for &b in bytes {
        acc |= b;
    }
    acc == 0
}

// -----------------------------------------------------------------------------
// Pure safe Rust RFC 7748 X25519 scalar multiplication (zero external crypto dep)
// -----------------------------------------------------------------------------

type Fe = [i64; 16];

fn unpack25519(n: &[u8; 32]) -> Fe {
    let mut out = [0i64; 16];
    for (slot, &[lo, hi]) in out.iter_mut().zip(n.as_chunks::<2>().0) {
        *slot = i64::from(lo) + (i64::from(hi) << 8);
    }
    out[15] &= 0x7fff;
    out
}

fn car25519(o: &mut Fe) {
    let mut carry = 0i64;
    for slot in o.iter_mut() {
        *slot += carry + 65536;
        let c = *slot >> 16;
        *slot -= c << 16;
        carry = c - 1;
    }
    o[0] += carry * 38;
}

#[allow(clippy::many_single_char_names, reason = "TweetNaCl RFC 7748 variable names")]
fn sel25519(p: &mut Fe, q: &mut Fe, b: i64) {
    let c = !(b - 1);
    for (pi, qi) in p.iter_mut().zip(q.iter_mut()) {
        let t = c & (*pi ^ *qi);
        *pi ^= t;
        *qi ^= t;
    }
}

fn pack25519(n: &Fe) -> [u8; 32] {
    let mut t = *n;
    car25519(&mut t);
    car25519(&mut t);
    car25519(&mut t);
    let mut m = [0i64; 16];
    for _ in 0..2 {
        let [m0, m_mid @ .., m15] = &mut m;
        let [t0, t_mid @ .., t15] = &t;
        let v0 = *t0 - 0xffed;
        let mut borrow = (v0 >> 16) & 1;
        *m0 = v0 & 0xffff;
        for (mi, &ti) in m_mid.iter_mut().zip(t_mid.iter()) {
            let v = ti - 0xffff - borrow;
            borrow = (v >> 16) & 1;
            *mi = v & 0xffff;
        }
        *m15 = *t15 - 0x7fff - borrow;
        let b = (*m15 >> 16) & 1;
        sel25519(&mut t, &mut m, 1 - b);
    }
    let mut out = [0u8; 32];
    for (&ti, pair) in t.iter().zip(out.as_chunks_mut::<2>().0) {
        let bytes = ti.to_le_bytes();
        *pair = [bytes[0], bytes[1]];
    }
    out
}

fn fe_add(a: &Fe, b: &Fe) -> Fe {
    let mut o = [0i64; 16];
    for ((oi, &ai), &bi) in o.iter_mut().zip(a.iter()).zip(b.iter()) {
        *oi = ai + bi;
    }
    o
}

fn fe_sub(a: &Fe, b: &Fe) -> Fe {
    let mut o = [0i64; 16];
    for ((oi, &ai), &bi) in o.iter_mut().zip(a.iter()).zip(b.iter()) {
        *oi = ai - bi;
    }
    o
}

fn fe_mul(a: &Fe, b: &Fe) -> Fe {
    let mut t = [0i64; 31];
    for (i, &ai) in a.iter().enumerate() {
        if let Some(window) = t.get_mut(i..i + 16) {
            for (dst, &bj) in window.iter_mut().zip(b.iter()) {
                *dst += ai * bj;
            }
        }
    }
    let mut o = [0i64; 16];
    for ((dst, &low), &high) in o.iter_mut().zip(t.iter()).zip(t.iter().skip(16)) {
        *dst = low + 38 * high;
    }
    o[15] = t[15];
    car25519(&mut o);
    car25519(&mut o);
    o
}

fn fe_sq(a: &Fe) -> Fe {
    fe_mul(a, a)
}

fn fe_inv(i: &Fe) -> Fe {
    let mut c = *i;
    for a in (0..=253).rev() {
        c = fe_sq(&c);
        if a != 2 && a != 4 {
            c = fe_mul(&c, i);
        }
    }
    c
}

/// Computes RFC 7748 `X25519(k, u)` with clamped `k` and canonical masked `u`.
#[must_use]
#[allow(clippy::many_single_char_names, reason = "RFC 7748 Montgomery ladder notation")]
pub fn x25519_scalarmult(scalar: &[u8; 32], u_coord: &[u8; 32]) -> [u8; 32] {
    let mut z = *scalar;
    z[0] &= 0xf8;
    z[31] &= 127;
    z[31] |= 64;

    let x = unpack25519(u_coord);
    let mut a = [0i64; 16];
    let mut b = x;
    let mut c = [0i64; 16];
    let mut d = [0i64; 16];
    a[0] = 1;
    d[0] = 1;
    let mut f_121665 = [0i64; 16];
    f_121665[0] = 0xdb41;
    f_121665[1] = 1;

    for (byte_idx, &zb) in z.iter().enumerate().rev() {
        for bit in (0..8).rev() {
            if byte_idx == 31 && bit == 7 {
                continue;
            }
            let r = i64::from((zb >> bit) & 1);
            sel25519(&mut a, &mut b, r);
            sel25519(&mut c, &mut d, r);
            let mut e = fe_add(&a, &c);
            a = fe_sub(&a, &c);
            c = fe_add(&b, &d);
            b = fe_sub(&b, &d);
            d = fe_sq(&e);
            let f = fe_sq(&a);
            a = fe_mul(&c, &a);
            c = fe_mul(&b, &e);
            e = fe_add(&a, &c);
            a = fe_sub(&a, &c);
            b = fe_sq(&a);
            c = fe_sub(&d, &f);
            a = fe_mul(&c, &f_121665);
            a = fe_add(&a, &d);
            c = fe_mul(&c, &a);
            a = fe_mul(&d, &f);
            d = fe_mul(&b, &x);
            b = fe_sq(&e);
            sel25519(&mut a, &mut b, r);
            sel25519(&mut c, &mut d, r);
        }
    }

    pack25519(&fe_mul(&a, &fe_inv(&c)))
}

/// Derives X25519 public key from 32-byte private key bytes per RFC 7748.
#[must_use]
pub fn derive_x25519_public_key(private_key: &[u8; 32]) -> [u8; 32] {
    let mut base = [0u8; 32];
    base[0] = 9;
    x25519_scalarmult(private_key, &base)
}

/// Rejects all-zero and RFC 7748 Curve25519 low-order small-subgroup public keys.
///
/// # Errors
///
/// Returns an error message if `public_key` is all zeros, matches an RFC 7748 low-order point,
/// or lies in a Curve25519 small subgroup.
pub fn validate_x25519_public_key(public_key: &[u8; 32]) -> Result<(), &'static str> {
    let mut masked = *public_key;
    masked[31] &= 0x7f;
    for bad in RFC7748_LOW_ORDER_POINTS {
        if *public_key == bad || masked == bad {
            return Err("WireGuard peer publicKey is all-zero or a low-order X25519 point");
        }
    }
    let mut probe_sk = [0u8; 32];
    probe_sk[0] = 8;
    probe_sk[31] = 64;
    let shared = x25519_scalarmult(&probe_sk, public_key);
    if is_all_zero(&shared) {
        return Err("WireGuard peer publicKey lies in an X25519 small subgroup");
    }
    Ok(())
}

