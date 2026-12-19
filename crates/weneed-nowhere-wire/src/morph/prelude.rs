// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Morph client sequence allocation (`Identity` + 48-bit `Counter`), TCP 64-byte
//! authenticated Prelude generation/verification, and UDP 12-byte Prelude generation.

use std::fmt;
use std::sync::atomic::{AtomicU64, Ordering};

use aws_lc_rs::constant_time;
use aws_lc_rs::rand::{SecureRandom, SystemRandom};
use zeroize::Zeroizing;

use crate::auth::hmac_sha256;
use crate::morph::keys::{MorphKeys, MorphPreludePolicy};

/// Wire length of the Morph TCP Prelude (`64` bytes).
pub const MORPH_TCP_PRELUDE_LEN: usize = 64;
/// Wire length of the Morph TCP client Nonce (`12` bytes).
pub const MORPH_TCP_NONCE_LEN: usize = 12;
/// Combined wire length of the Morph TCP client bootstrap header (`64 + 12 = 76` bytes).
pub const MORPH_TCP_CLIENT_HEADER_LEN: usize = MORPH_TCP_PRELUDE_LEN + MORPH_TCP_NONCE_LEN;
/// Wire length of the per-socket Morph UDP Prelude (`12` bytes).
pub const MORPH_UDP_PRELUDE_LEN: usize = 12;
/// Maximum permitted 48-bit Morph TCP Counter (`2^48 - 1 = 281_474_976_710_655`).
pub const MORPH_MAX_COUNTER: u64 = (1u64 << 48) - 1;

const PREFIX_LEN: usize = 32;
const TAIL_LEN: usize = 32;
const HIGH_BITS_LEN: usize = 4;
const IDENTITY_LEN: usize = 8;
const COUNTER_LEN: usize = 6;
const TAG_LEN: usize = 14;
const PAYLOAD_LEN: usize = IDENTITY_LEN + COUNTER_LEN + TAG_LEN; // 28 bytes = 224 bits

const PRINTABLE_ASCII_MIN: u8 = 0x20;
const PRINTABLE_ASCII_COUNT: u8 = 0x7e - 0x20 + 1; // 95

/// Errors returned by Morph Prelude encoding, decoding, or sequence allocation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum MorphPreludeError {
    /// OS CSPRNG failed to supply random bytes.
    RandomFailure,
    /// Counter is zero or exceeds `2^48 - 1`.
    InvalidCounter,
    /// Client 48-bit sequence counter reached `2^48 - 1` and cannot allocate more.
    CounterExhausted,
    /// TCP Prelude 14-byte authentication tag did not verify in constant time.
    AuthenticationFailed,
}

impl fmt::Display for MorphPreludeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::RandomFailure => f.write_str("CSPRNG failure during Morph prelude generation"),
            Self::InvalidCounter => {
                f.write_str("Morph TCP counter must be within 1..=281474976710655")
            }
            Self::CounterExhausted => f.write_str("Morph TCP 48-bit counter sequence exhausted"),
            Self::AuthenticationFailed => {
                f.write_str("Morph TCP prelude authentication tag mismatch")
            }
        }
    }
}

impl std::error::Error for MorphPreludeError {}

/// Thread-safe client sequence generator holding one 64-bit random `Identity`
/// and a strictly increasing 48-bit `Counter` starting at `1`.
#[derive(Debug)]
pub struct MorphSequence {
    identity: u64,
    next_counter: AtomicU64,
}

impl MorphSequence {
    /// Creates a new sequence with a fresh CSPRNG 64-bit `Identity` and initial
    /// `Counter = 1`.
    ///
    /// # Errors
    /// Returns [`MorphPreludeError::RandomFailure`] if the system CSPRNG fails.
    pub fn new_random() -> Result<Self, MorphPreludeError> {
        let rng = SystemRandom::new();
        let mut id_bytes = [0u8; 8];
        rng.fill(&mut id_bytes)
            .map_err(|_| MorphPreludeError::RandomFailure)?;
        Ok(Self {
            identity: u64::from_be_bytes(id_bytes),
            next_counter: AtomicU64::new(1),
        })
    }

    /// Creates a sequence with an explicit `identity` and `start_counter` (`1..=2^48 - 1`).
    ///
    /// # Errors
    /// Returns [`MorphPreludeError::InvalidCounter`] if `start_counter == 0` or
    /// `start_counter > MORPH_MAX_COUNTER`.
    pub fn with_identity_and_start(
        identity: u64,
        start_counter: u64,
    ) -> Result<Self, MorphPreludeError> {
        if start_counter == 0 || start_counter > MORPH_MAX_COUNTER {
            return Err(MorphPreludeError::InvalidCounter);
        }
        Ok(Self {
            identity,
            next_counter: AtomicU64::new(start_counter),
        })
    }

    /// Returns the 64-bit sequence `Identity`.
    #[must_use]
    pub const fn identity(&self) -> u64 {
        self.identity
    }

    /// Atomically allocates the next unique `(identity, counter)` pair,
    /// stopping before wrapping past `2^48 - 1`.
    ///
    /// # Errors
    /// Returns [`MorphPreludeError::CounterExhausted`] once `2^48 - 1` has been consumed.
    pub fn allocate(&self) -> Result<(u64, u64), MorphPreludeError> {
        let allocated = self
            .next_counter
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |current| {
                if (1..=MORPH_MAX_COUNTER).contains(&current) {
                    Some(current + 1)
                } else {
                    None
                }
            })
            .map_err(|_| MorphPreludeError::CounterExhausted)?;
        Ok((self.identity, allocated))
    }
}

/// Generates a fresh 12-byte cryptographically random Morph Nonce.
///
/// # Errors
/// Returns [`MorphPreludeError::RandomFailure`] if the system CSPRNG fails.
pub fn generate_morph_nonce() -> Result<[u8; MORPH_TCP_NONCE_LEN], MorphPreludeError> {
    let rng = SystemRandom::new();
    let mut nonce = [0u8; MORPH_TCP_NONCE_LEN];
    rng.fill(&mut nonce)
        .map_err(|_| MorphPreludeError::RandomFailure)?;
    Ok(nonce)
}

struct BufferedCsprng {
    rng: SystemRandom,
    buf: [u8; 128],
    pos: usize,
}

impl BufferedCsprng {
    fn new() -> Result<Self, MorphPreludeError> {
        let rng = SystemRandom::new();
        let mut buf = [0u8; 128];
        rng.fill(&mut buf)
            .map_err(|_| MorphPreludeError::RandomFailure)?;
        Ok(Self { rng, buf, pos: 0 })
    }

    fn next_byte(&mut self) -> Result<u8, MorphPreludeError> {
        if self.pos >= self.buf.len() {
            self.rng
                .fill(&mut self.buf)
                .map_err(|_| MorphPreludeError::RandomFailure)?;
            self.pos = 0;
        }
        let b = self.buf[self.pos];
        self.pos += 1;
        Ok(b)
    }

    fn uniform_below(&mut self, bound: u8) -> Result<u8, MorphPreludeError> {
        let bound_u16 = u16::from(bound);
        let accept_limit = 256u16 - (256u16 % bound_u16);
        loop {
            let candidate = self.next_byte()?;
            if u16::from(candidate) < accept_limit {
                return Ok(candidate % bound);
            }
        }
    }

    fn next_printable_ascii(&mut self) -> Result<u8, MorphPreludeError> {
        Ok(PRINTABLE_ASCII_MIN + self.uniform_below(PRINTABLE_ASCII_COUNT)?)
    }

    fn next_low7(&mut self) -> Result<u8, MorphPreludeError> {
        Ok(self.next_byte()? & 0x7f)
    }
}

/// Generates 64 base bytes according to the sender's [`MorphPreludePolicy`].
///
/// # Errors
/// Returns [`MorphPreludeError::RandomFailure`] if the system CSPRNG fails.
pub fn generate_tcp_prelude_base(
    policy: MorphPreludePolicy,
) -> Result<[u8; MORPH_TCP_PRELUDE_LEN], MorphPreludeError> {
    let mut rng = BufferedCsprng::new()?;
    let mut base = [0u8; MORPH_TCP_PRELUDE_LEN];
    match policy {
        MorphPreludePolicy::Fade => {
            let a = usize::from(8 + rng.uniform_below(5)?); // uniform 8..=12
            let b = usize::from(16 + rng.uniform_below(17)?); // uniform 16..=32
            for slot in &mut base[..a] {
                *slot = rng.next_printable_ascii()?;
            }
            for slot in &mut base[a..b] {
                *slot = rng.next_low7()?;
            }
            for slot in &mut base[b..] {
                *slot = rng.next_byte()?;
            }
        }
        MorphPreludePolicy::Low7 => {
            for slot in &mut base {
                *slot = rng.next_low7()?;
            }
        }
        MorphPreludePolicy::Full8 => {
            for slot in &mut base {
                *slot = rng.next_byte()?;
            }
        }
    }
    Ok(base)
}

/// Packs bit 7 of each of the 32 tail bytes (in wire order, MSB first) into 4 bytes `H`.
#[must_use]
pub fn extract_tail_high_bits(tail: &[u8; TAIL_LEN]) -> [u8; HIGH_BITS_LEN] {
    let mut h = [0u8; HIGH_BITS_LEN];
    for (idx, &byte) in tail.iter().enumerate() {
        let high_bit = (byte >> 7) & 1;
        let out_byte = idx / 8;
        let out_shift = 7 - (idx % 8);
        h[out_byte] |= high_bit << out_shift;
    }
    h
}

/// Encodes an authenticated 64-byte Morph TCP Prelude from an explicit 64-byte
/// `base`, 12-byte `nonce`, 64-bit `identity`, and 48-bit `counter`.
///
/// Preserves `base[0..32]` and bit 7 of every tail byte `base[32..64]`.
///
/// # Errors
/// Returns [`MorphPreludeError::InvalidCounter`] if `counter == 0` or `counter > 2^48 - 1`.
pub fn encode_tcp_prelude_with_base(
    base: [u8; MORPH_TCP_PRELUDE_LEN],
    nonce: &[u8; MORPH_TCP_NONCE_LEN],
    identity: u64,
    counter: u64,
    keys: &MorphKeys,
) -> Result<[u8; MORPH_TCP_PRELUDE_LEN], MorphPreludeError> {
    if counter == 0 || counter > MORPH_MAX_COUNTER {
        return Err(MorphPreludeError::InvalidCounter);
    }

    let mut tail = [0u8; TAIL_LEN];
    tail.copy_from_slice(&base[PREFIX_LEN..]);
    let h = extract_tail_high_bits(&tail);

    let id_be = identity.to_be_bytes();
    let counter_be_full = counter.to_be_bytes();
    let counter_be = [
        counter_be_full[2],
        counter_be_full[3],
        counter_be_full[4],
        counter_be_full[5],
        counter_be_full[6],
        counter_be_full[7],
    ];

    // Tag = HMAC-SHA256(tcp_prelude_auth, N || P || H || I || C)[0..14)
    let mut auth_input = Zeroizing::new(
        [0u8; MORPH_TCP_NONCE_LEN + PREFIX_LEN + HIGH_BITS_LEN + IDENTITY_LEN + COUNTER_LEN],
    );
    auth_input[..12].copy_from_slice(nonce);
    auth_input[12..44].copy_from_slice(&base[..PREFIX_LEN]);
    auth_input[44..48].copy_from_slice(&h);
    auth_input[48..56].copy_from_slice(&id_be);
    auth_input[56..62].copy_from_slice(&counter_be);
    let tag_full = Zeroizing::new(hmac_sha256(keys.tcp_prelude_auth(), &*auth_input));

    // Mask = HMAC-SHA256(tcp_prelude_mask, N || P || H)[0..28)
    let mut mask_input = Zeroizing::new([0u8; MORPH_TCP_NONCE_LEN + PREFIX_LEN + HIGH_BITS_LEN]);
    mask_input[..12].copy_from_slice(nonce);
    mask_input[12..44].copy_from_slice(&base[..PREFIX_LEN]);
    mask_input[44..48].copy_from_slice(&h);
    let mask_full = Zeroizing::new(hmac_sha256(keys.tcp_prelude_mask(), &*mask_input));

    let mut unmasked = Zeroizing::new([0u8; PAYLOAD_LEN]);
    unmasked[..8].copy_from_slice(&id_be);
    unmasked[8..14].copy_from_slice(&counter_be);
    unmasked[14..28].copy_from_slice(&tag_full[..TAG_LEN]);

    let mut payload = [0u8; PAYLOAD_LEN];
    for (idx, dst) in payload.iter_mut().enumerate() {
        *dst = unmasked[idx] ^ mask_full[idx];
    }

    let mut out = base;
    for t_idx in 0..TAIL_LEN {
        out[PREFIX_LEN + t_idx] &= 0x80;
    }
    for bit_index in 0..(PAYLOAD_LEN * 8) {
        let src_byte = bit_index / 8;
        let src_shift = 7 - (bit_index % 8);
        let bit_val = (payload[src_byte] >> src_shift) & 1;

        let tail_idx = bit_index / 7;
        let tail_shift = 6 - (bit_index % 7);
        out[PREFIX_LEN + tail_idx] |= bit_val << tail_shift;
    }

    Ok(out)
}

/// Generates a 64-byte authenticated Morph TCP Prelude under `policy`.
///
/// # Errors
/// Returns [`MorphPreludeError::InvalidCounter`] or [`MorphPreludeError::RandomFailure`].
pub fn generate_tcp_prelude(
    policy: MorphPreludePolicy,
    nonce: &[u8; MORPH_TCP_NONCE_LEN],
    identity: u64,
    counter: u64,
    keys: &MorphKeys,
) -> Result<[u8; MORPH_TCP_PRELUDE_LEN], MorphPreludeError> {
    let base = generate_tcp_prelude_base(policy)?;
    encode_tcp_prelude_with_base(base, nonce, identity, counter, keys)
}

/// Allocates `(identity, counter)` from `sequence`, generates a fresh 12-byte
/// `nonce`, and builds the complete 76-byte `Prelude (64) || Nonce (12)` client header.
///
/// # Errors
/// Returns [`MorphPreludeError::CounterExhausted`] or [`MorphPreludeError::RandomFailure`].
pub fn generate_tcp_client_header(
    policy: MorphPreludePolicy,
    sequence: &MorphSequence,
    keys: &MorphKeys,
) -> Result<([u8; MORPH_TCP_CLIENT_HEADER_LEN], [u8; MORPH_TCP_NONCE_LEN], u64, u64), MorphPreludeError>
{
    let (identity, counter) = sequence.allocate()?;
    let nonce = generate_morph_nonce()?;
    let prelude = generate_tcp_prelude(policy, &nonce, identity, counter, keys)?;
    let mut header = [0u8; MORPH_TCP_CLIENT_HEADER_LEN];
    header[..MORPH_TCP_PRELUDE_LEN].copy_from_slice(&prelude);
    header[MORPH_TCP_PRELUDE_LEN..].copy_from_slice(&nonce);
    Ok((header, nonce, identity, counter))
}

/// Unpacks and verifies a received 64-byte Morph TCP Prelude and 12-byte Nonce
/// in constant time, returning `(identity, counter)`.
///
/// Rejects `counter == 0` and invalid authentication tags.
///
/// # Errors
/// Returns [`MorphPreludeError::AuthenticationFailed`] if the 14-byte tag mismatches,
/// or [`MorphPreludeError::InvalidCounter`] if the unpacked counter is zero.
pub fn verify_and_decode_tcp_prelude(
    prelude: &[u8; MORPH_TCP_PRELUDE_LEN],
    nonce: &[u8; MORPH_TCP_NONCE_LEN],
    keys: &MorphKeys,
) -> Result<(u64, u64), MorphPreludeError> {
    let mut tail = [0u8; TAIL_LEN];
    tail.copy_from_slice(&prelude[PREFIX_LEN..]);
    let h = extract_tail_high_bits(&tail);

    let mut payload = [0u8; PAYLOAD_LEN];
    for bit_index in 0..(PAYLOAD_LEN * 8) {
        let tail_idx = bit_index / 7;
        let tail_shift = 6 - (bit_index % 7);
        let bit_val = (prelude[PREFIX_LEN + tail_idx] >> tail_shift) & 1;

        let dst_byte = bit_index / 8;
        let dst_shift = 7 - (bit_index % 8);
        payload[dst_byte] |= bit_val << dst_shift;
    }

    let mut mask_input = Zeroizing::new([0u8; MORPH_TCP_NONCE_LEN + PREFIX_LEN + HIGH_BITS_LEN]);
    mask_input[..12].copy_from_slice(nonce);
    mask_input[12..44].copy_from_slice(&prelude[..PREFIX_LEN]);
    mask_input[44..48].copy_from_slice(&h);
    let mask_full = Zeroizing::new(hmac_sha256(keys.tcp_prelude_mask(), &*mask_input));

    let mut unmasked = Zeroizing::new([0u8; PAYLOAD_LEN]);
    for (idx, dst) in unmasked.iter_mut().enumerate() {
        *dst = payload[idx] ^ mask_full[idx];
    }

    let mut auth_input = Zeroizing::new(
        [0u8; MORPH_TCP_NONCE_LEN + PREFIX_LEN + HIGH_BITS_LEN + IDENTITY_LEN + COUNTER_LEN],
    );
    auth_input[..12].copy_from_slice(nonce);
    auth_input[12..44].copy_from_slice(&prelude[..PREFIX_LEN]);
    auth_input[44..48].copy_from_slice(&h);
    auth_input[48..62].copy_from_slice(&unmasked[..14]);
    let expected_tag_full = Zeroizing::new(hmac_sha256(keys.tcp_prelude_auth(), &*auth_input));

    if constant_time::verify_slices_are_equal(&unmasked[14..28], &expected_tag_full[..TAG_LEN])
        .is_err()
    {
        return Err(MorphPreludeError::AuthenticationFailed);
    }

    let identity = u64::from_be_bytes([
        unmasked[0],
        unmasked[1],
        unmasked[2],
        unmasked[3],
        unmasked[4],
        unmasked[5],
        unmasked[6],
        unmasked[7],
    ]);
    let counter = u64::from_be_bytes([
        0,
        0,
        unmasked[8],
        unmasked[9],
        unmasked[10],
        unmasked[11],
        unmasked[12],
        unmasked[13],
    ]);

    if counter == 0 || counter > MORPH_MAX_COUNTER {
        return Err(MorphPreludeError::InvalidCounter);
    }

    Ok((identity, counter))
}

/// Generates the per-socket 12-byte Morph UDP Prelude under `policy`.
///
/// - `Fade`: 2 printable ASCII (`0x20..=0x7e`) + 8 low7 (`0x00..=0x7f`) + 2 full8 (`0x00..=0xff`)
/// - `Low7`: 12 low7 bytes (`0x00..=0x7f`)
/// - `Full8`: 12 full8 bytes (`0x00..=0xff`)
///
/// # Errors
/// Returns [`MorphPreludeError::RandomFailure`] if the system CSPRNG fails.
pub fn generate_udp_prelude(
    policy: MorphPreludePolicy,
) -> Result<[u8; MORPH_UDP_PRELUDE_LEN], MorphPreludeError> {
    let mut rng = BufferedCsprng::new()?;
    let mut out = [0u8; MORPH_UDP_PRELUDE_LEN];
    match policy {
        MorphPreludePolicy::Fade => {
            for slot in &mut out[..2] {
                *slot = rng.next_printable_ascii()?;
            }
            for slot in &mut out[2..10] {
                *slot = rng.next_low7()?;
            }
            for slot in &mut out[10..12] {
                *slot = rng.next_byte()?;
            }
        }
        MorphPreludePolicy::Low7 => {
            for slot in &mut out {
                *slot = rng.next_low7()?;
            }
        }
        MorphPreludePolicy::Full8 => {
            for slot in &mut out {
                *slot = rng.next_byte()?;
            }
        }
    }
    Ok(out)
}
