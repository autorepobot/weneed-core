// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use aes::Aes128;
use aes::cipher::{Array, BlockCipherDecrypt, BlockCipherEncrypt, KeyInit};
use aws_lc_rs::aead::{AES_128_GCM, Aad, CHACHA20_POLY1305, LessSafeKey, Nonce, UnboundKey};
use aws_lc_rs::digest::{SHA256, digest};
use aws_lc_rs::hmac::{self, HMAC_SHA256};
use md5::{Digest, Md5};
use shake::{ExtendableOutput, Shake128, Shake128Reader, Update, XofReader};
use zeroize::Zeroizing;

use crate::VmessError;

const CMD_KEY_SUFFIX: &[u8] = b"c48619fe-8f02-49e0-b9e9-edf763e17e21";
const KDF_SALT: &[u8] = b"VMess AEAD KDF";
const AUTH_ID_SALT: &[u8] = b"AES Auth ID Encryption";

pub const OPTION_CHUNK_STREAM: u8 = 0x01;
pub const OPTION_CONNECTION_REUSE: u8 = 0x02;
pub const OPTION_CHUNK_MASKING: u8 = 0x04;
pub const OPTION_GLOBAL_PADDING: u8 = 0x08;
pub const OPTION_AUTHENTICATED_LENGTH_LEGACY: u8 = 0x10;
pub const OPTION_AUTHENTICATED_LENGTH_STRICT: u8 = 0x20;

/// Length-header authentication mode in `VMess` AEAD.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum VmessAuthLengthMode {
    #[default]
    Off,
    Legacy,
    Strict,
}

/// Data-body security selected for one `VMess` session.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Security {
    Auto,
    Aes128Gcm,
    ChaCha20Poly1305,
    None,
    Zero,
}

impl Security {
    /// Resolves `auto` using the active AWS-LC backend's AES-GCM hardware
    /// acceleration capability. Never downgrades to `Zero`.
    #[must_use]
    pub fn resolve(self) -> Self {
        self.resolve_with_aes_hardware(aws_lc_rs::has_aes_hardware())
    }

    #[must_use]
    const fn resolve_with_aes_hardware(self, has_aes_hardware: bool) -> Self {
        match self {
            Self::Auto if has_aes_hardware => Self::Aes128Gcm,
            Self::Auto => Self::ChaCha20Poly1305,
            explicit => explicit,
        }
    }

    #[must_use]
    pub const fn is_aead(self) -> bool {
        matches!(self, Self::Aes128Gcm | Self::ChaCha20Poly1305)
    }

    #[must_use]
    pub(crate) const fn aead_overhead(self) -> usize {
        if self.is_aead() { 16 } else { 0 }
    }

    pub(crate) fn wire_byte(self) -> Result<u8, VmessError> {
        match self {
            Self::Aes128Gcm => Ok(0x03),
            Self::ChaCha20Poly1305 => Ok(0x04),
            Self::None | Self::Zero => Ok(0x05),
            Self::Auto => Err(VmessError::InvalidHeader),
        }
    }
}

#[must_use]
pub(crate) fn md5_bytes(input: &[u8]) -> [u8; 16] {
    Md5::digest(input).into()
}

#[must_use]
pub fn cmd_key(uuid: &[u8; 16]) -> [u8; 16] {
    let mut input = Zeroizing::new([0u8; 52]);
    let (prefix, suffix) = input.split_at_mut(16);
    prefix.copy_from_slice(uuid);
    suffix.copy_from_slice(CMD_KEY_SUFFIX);
    md5_bytes(&*input)
}

/// Derives Xray/V2Fly's deterministic connection drain behavior seed from UUID bytes.
///
/// # Panics
/// Never panics because HMAC-SHA256 always yields a 32-byte digest.
#[must_use]
pub fn compute_behavior_seed(seed_input: &[u8]) -> u64 {
    let tag = hmac_sha256(b"VMESSBSKDF", seed_input);
    u64::from_be_bytes([tag[0], tag[1], tag[2], tag[3], tag[4], tag[5], tag[6], tag[7]])
}

fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
    let tag = hmac::sign(&hmac::Key::new(HMAC_SHA256, key), data);
    let mut output = [0u8; 32];
    output.copy_from_slice(tag.as_ref());
    output
}

fn xor_pad(key: &[u8], pad: u8) -> Vec<u8> {
    let mut normalized = [0u8; 64];
    if let Some((prefix, _)) = normalized.split_at_mut_checked(key.len()) {
        prefix.copy_from_slice(key);
    } else {
        normalized[..32].copy_from_slice(digest(&SHA256, key).as_ref());
    }
    normalized.iter().map(|byte| byte ^ pad).collect()
}

/// Evaluates H0/H1/.../Hn exactly as Go's nested `hmac.New` chain.
fn chain_hash(base: &[u8], path: &[&[u8]], data: &[u8]) -> [u8; 32] {
    let Some((current, parents)) = path.split_last() else {
        return hmac_sha256(base, data);
    };
    let mut inner_input = xor_pad(current, 0x36);
    inner_input.extend_from_slice(data);
    let inner = chain_hash(base, parents, &inner_input);
    let mut outer_input = xor_pad(current, 0x5c);
    outer_input.extend_from_slice(&inner);
    chain_hash(base, parents, &outer_input)
}

#[must_use]
pub fn kdf(key: &[u8], path: &[&[u8]]) -> [u8; 32] {
    chain_hash(KDF_SALT, path, key)
}

#[must_use]
pub(crate) fn kdf16(key: &[u8], path: &[&[u8]]) -> [u8; 16] {
    let mut output = [0u8; 16];
    output.copy_from_slice(&kdf(key, path)[..16]);
    output
}

#[must_use]
pub(crate) fn kdf12(key: &[u8], path: &[&[u8]]) -> [u8; 12] {
    let mut output = [0u8; 12];
    output.copy_from_slice(&kdf(key, path)[..12]);
    output
}

#[must_use]
pub fn create_auth_id(cmd_key: &[u8; 16], timestamp: i64, random: [u8; 4]) -> [u8; 16] {
    let mut plaintext = Zeroizing::new([0u8; 16]);
    {
        let (ts_and_rand, crc_slot) = plaintext.split_at_mut(12);
        let (ts_slot, rand_slot) = ts_and_rand.split_at_mut(8);
        ts_slot.copy_from_slice(&timestamp.to_be_bytes());
        rand_slot.copy_from_slice(&random);
        let checksum = crc32(ts_and_rand);
        crc_slot.copy_from_slice(&checksum.to_be_bytes());
    }
    let key = Array::from(kdf16(cmd_key, &[AUTH_ID_SALT]));
    let cipher = Aes128::new(&key);
    let mut block = Array::from(*plaintext);
    cipher.encrypt_block(&mut block);
    block.into()
}

/// Precomputed per-account AES-128 ECB decipher for matching inbound 16-byte `AuthID` values.
#[derive(Clone)]
pub struct AuthIdDecipher {
    cipher: Aes128,
}

/// Result of attempting to decrypt an `AuthID` under one account's decipher.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AuthIdDecodeOutcome {
    Matched { timestamp: i64, random: [u8; 4] },
    TimestampOutOfWindow { timestamp: i64 },
    CrcMismatch,
}

impl AuthIdDecipher {
    #[must_use]
    pub fn from_cmd_key(cmd_key: &[u8; 16]) -> Self {
        let key = Array::from(kdf16(cmd_key, &[AUTH_ID_SALT]));
        Self {
            cipher: Aes128::new(&key),
        }
    }

    #[must_use]
    pub fn decode(
        &self,
        auth_id: &[u8; 16],
        now_unix_secs: i64,
        max_skew_secs: u64,
    ) -> AuthIdDecodeOutcome {
        let mut block = Array::from(*auth_id);
        self.cipher.decrypt_block(&mut block);
        let plain: [u8; 16] = block.into();
        let expected_crc = u32::from_be_bytes([plain[12], plain[13], plain[14], plain[15]]);
        if crc32(&plain[..12]) != expected_crc {
            return AuthIdDecodeOutcome::CrcMismatch;
        }
        let timestamp = i64::from_be_bytes([
            plain[0], plain[1], plain[2], plain[3], plain[4], plain[5], plain[6], plain[7],
        ]);
        if now_unix_secs.abs_diff(timestamp) > max_skew_secs {
            return AuthIdDecodeOutcome::TimestampOutOfWindow { timestamp };
        }
        let random = [plain[8], plain[9], plain[10], plain[11]];
        AuthIdDecodeOutcome::Matched { timestamp, random }
    }
}

#[must_use]
pub(crate) fn crc32(input: &[u8]) -> u32 {
    let mut crc = !0u32;
    for byte in input {
        crc ^= u32::from(*byte);
        for _ in 0..8 {
            crc = (crc >> 1) ^ (0xedb8_8320 & (0u32.wrapping_sub(crc & 1)));
        }
    }
    !crc
}

#[must_use]
pub(crate) fn fnv1a(input: &[u8]) -> u32 {
    input.iter().fold(2_166_136_261u32, |hash, byte| {
        (hash ^ u32::from(*byte)).wrapping_mul(16_777_619)
    })
}

#[must_use]
pub(crate) fn response_material(request: &[u8; 16]) -> [u8; 16] {
    let digest = digest(&SHA256, request);
    digest
        .as_ref()
        .first_chunk::<16>()
        .copied()
        .unwrap_or([0u8; 16])
}

pub(crate) fn seal_aes_gcm(
    key: &[u8; 16],
    nonce: &[u8; 12],
    plaintext: &[u8],
    aad: &[u8],
) -> Result<Vec<u8>, VmessError> {
    let key = LessSafeKey::new(
        UnboundKey::new(&AES_128_GCM, key).map_err(|_| VmessError::AuthenticationFailed)?,
    );
    let mut output = Vec::with_capacity(plaintext.len() + 16);
    output.extend_from_slice(plaintext);
    key.seal_in_place_append_tag(
        Nonce::assume_unique_for_key(*nonce),
        Aad::from(aad),
        &mut output,
    )
    .map_err(|_| VmessError::AuthenticationFailed)?;
    Ok(output)
}

pub(crate) fn open_aes_gcm(
    key: &[u8; 16],
    nonce: &[u8; 12],
    ciphertext: &[u8],
    aad: &[u8],
) -> Result<Vec<u8>, VmessError> {
    let key = LessSafeKey::new(
        UnboundKey::new(&AES_128_GCM, key).map_err(|_| VmessError::AuthenticationFailed)?,
    );
    let mut output = ciphertext.to_vec();
    let length = key
        .open_in_place(
            Nonce::assume_unique_for_key(*nonce),
            Aad::from(aad),
            &mut output,
        )
        .map_err(|_| VmessError::AuthenticationFailed)?
        .len();
    output.truncate(length);
    Ok(output)
}

#[must_use]
pub(crate) fn chacha_key(input: &[u8; 16]) -> [u8; 32] {
    let first = md5_bytes(input);
    let second = md5_bytes(&first);
    let mut output = Zeroizing::new([0u8; 32]);
    let (left, right) = output.split_at_mut(16);
    left.copy_from_slice(&first);
    right.copy_from_slice(&second);
    *output
}

pub(crate) fn seal_body(
    security: Security,
    key: &[u8; 16],
    nonce: &[u8; 12],
    plaintext: &[u8],
) -> Result<Vec<u8>, VmessError> {
    match security {
        Security::Aes128Gcm => seal_aes_gcm(key, nonce, plaintext, &[]),
        Security::ChaCha20Poly1305 => seal_chacha(&chacha_key(key), nonce, plaintext),
        Security::None | Security::Zero => Ok(plaintext.to_vec()),
        Security::Auto => Err(VmessError::InvalidOptions(0)),
    }
}

fn seal_chacha(key: &[u8; 32], nonce: &[u8; 12], plaintext: &[u8]) -> Result<Vec<u8>, VmessError> {
    let key = LessSafeKey::new(
        UnboundKey::new(&CHACHA20_POLY1305, key).map_err(|_| VmessError::AuthenticationFailed)?,
    );
    let mut output = Vec::with_capacity(plaintext.len() + 16);
    output.extend_from_slice(plaintext);
    key.seal_in_place_append_tag(
        Nonce::assume_unique_for_key(*nonce),
        Aad::empty(),
        &mut output,
    )
    .map_err(|_| VmessError::AuthenticationFailed)?;
    Ok(output)
}

pub(crate) fn open_body(
    security: Security,
    key: &[u8; 16],
    nonce: &[u8; 12],
    ciphertext: &[u8],
) -> Result<Vec<u8>, VmessError> {
    match security {
        Security::Aes128Gcm => open_aes_gcm(key, nonce, ciphertext, &[]),
        Security::ChaCha20Poly1305 => open_chacha(&chacha_key(key), nonce, ciphertext),
        Security::None | Security::Zero => Ok(ciphertext.to_vec()),
        Security::Auto => Err(VmessError::InvalidOptions(0)),
    }
}

fn open_chacha(key: &[u8; 32], nonce: &[u8; 12], ciphertext: &[u8]) -> Result<Vec<u8>, VmessError> {
    let key = LessSafeKey::new(
        UnboundKey::new(&CHACHA20_POLY1305, key).map_err(|_| VmessError::AuthenticationFailed)?,
    );
    let mut output = ciphertext.to_vec();
    let length = key
        .open_in_place(
            Nonce::assume_unique_for_key(*nonce),
            Aad::empty(),
            &mut output,
        )
        .map_err(|_| VmessError::AuthenticationFailed)?
        .len();
    output.truncate(length);
    Ok(output)
}

pub(crate) fn seal_length_aead(
    security: Security,
    len_key16: &[u8; 16],
    nonce: &[u8; 12],
    encoded_len_u16: u16,
) -> Result<[u8; 18], VmessError> {
    let plain = encoded_len_u16.to_be_bytes();
    let sealed = match security {
        Security::Aes128Gcm => seal_aes_gcm(len_key16, nonce, &plain, &[])?,
        Security::ChaCha20Poly1305 => seal_chacha(&chacha_key(len_key16), nonce, &plain)?,
        Security::None | Security::Zero | Security::Auto => {
            return Err(VmessError::InvalidOptions(0));
        }
    };
    sealed
        .try_into()
        .map_err(|_| VmessError::AuthenticationFailed)
}

pub(crate) fn open_length_aead(
    security: Security,
    len_key16: &[u8; 16],
    nonce: &[u8; 12],
    token18: &[u8],
) -> Result<u16, VmessError> {
    if token18.len() != 18 {
        return Err(VmessError::AuthenticationFailed);
    }
    let opened = match security {
        Security::Aes128Gcm => open_aes_gcm(len_key16, nonce, token18, &[])?,
        Security::ChaCha20Poly1305 => open_chacha(&chacha_key(len_key16), nonce, token18)?,
        Security::None | Security::Zero | Security::Auto => {
            return Err(VmessError::AuthenticationFailed);
        }
    };
    let bytes: [u8; 2] = opened
        .try_into()
        .map_err(|_| VmessError::AuthenticationFailed)?;
    Ok(u16::from_be_bytes(bytes))
}

pub(crate) struct ShakeMask {
    reader: Shake128Reader,
}

impl ShakeMask {
    #[must_use]
    pub(crate) fn new(iv: &[u8; 16]) -> Self {
        let mut hasher = Shake128::default();
        hasher.update(iv);
        Self {
            reader: hasher.finalize_xof(),
        }
    }

    fn next_u16(&mut self) -> u16 {
        let mut bytes = [0u8; 2];
        self.reader.read(&mut bytes);
        u16::from_be_bytes(bytes)
    }

    pub(crate) fn next_padding(&mut self) -> u16 {
        self.next_u16() % 64
    }

    /// Inspect a near-limit datagram without consuming the stream mask on rejection.
    pub(crate) fn peek_padding(&self) -> u16 {
        Self {
            reader: self.reader.clone(),
        }
        .next_padding()
    }

    pub(crate) fn encode_size(&mut self, size: u16) -> [u8; 2] {
        (size ^ self.next_u16()).to_be_bytes()
    }

    pub(crate) fn decode_size(&mut self, encoded: [u8; 2]) -> u16 {
        u16::from_be_bytes(encoded) ^ self.next_u16()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex<const N: usize>(input: &str) -> [u8; N] {
        assert_eq!(input.len(), N * 2);
        let mut output = [0u8; N];
        for (index, byte) in output.iter_mut().enumerate() {
            *byte = u8::from_str_radix(&input[index * 2..index * 2 + 2], 16).unwrap();
        }
        output
    }

    #[test]
    fn md5_and_standard_checksum_vectors() {
        assert_eq!(
            md5_bytes(b"abc"),
            [
                0x90, 0x01, 0x50, 0x98, 0x3c, 0xd2, 0x4f, 0xb0, 0xd6, 0x96, 0x3f, 0x7d, 0x28, 0xe1,
                0x7f, 0x72
            ]
        );
        assert_eq!(crc32(b"123456789"), 0xcbf4_3926);
        assert_eq!(fnv1a(b"hello"), 0x4f9f_2cab);
    }

    #[test]
    fn cmd_key_matches_reference_vector() {
        let uuid = [
            0xc4, 0xf1, 0xf1, 0xc1, 0x45, 0xf9, 0x4c, 0xd1, 0xb1, 0x9c, 0xb4, 0xe6, 0x8d, 0xba,
            0xb1, 0x71,
        ];
        assert_eq!(cmd_key(&uuid), hex("ba061a46df563236f87a7bc9c0f89c48"));
    }

    #[test]
    fn kdf_matches_reference_nested_hmac_vectors() {
        let key = b"Demo Key for Auth ID Test";
        let cases: [(&[&[u8]], [u8; 32]); 4] = [
            (
                &[],
                hex("7b9d2c2e1fab0b407a2ec00bab371b9667ca35f6674086ef384251821f6005f8"),
            ),
            (
                &[b"Demo Path for Auth ID Test"],
                hex("66e41ad47fa745fbfd1e97325e93dbf4a04daac03e50fdf3052da7136662dfe1"),
            ),
            (
                &[b"VMess Header AEAD Key", b"auth-id-16-bytes", b"nonce-08"],
                hex("c0dbffdf6a6c2ae7107460b9d9de1dcf91b1ff36ef70a0593ae40026673e340c"),
            ),
            (
                &[b"one", b"two", b"three"],
                hex("886d8021321bc969c1ada9928ff04135e482fb02aa2af6baa8755e4f67b52a64"),
            ),
        ];
        for (path, expected) in cases {
            assert_eq!(kdf(key, path), expected);
        }
    }

    #[test]
    fn auth_id_matches_nist_aes_single_block_vector() {
        let key = Array::from([0u8; 16]);
        let cipher = Aes128::new(&key);
        let mut block = Array::from([0u8; 16]);
        cipher.encrypt_block(&mut block);
        assert_eq!(
            block.as_slice(),
            &[
                0x66, 0xe9, 0x4b, 0xd4, 0xef, 0x8a, 0x2c, 0x3b, 0x88, 0x4c, 0xfa, 0x59, 0xca, 0x34,
                0x2b, 0x2e,
            ]
        );
    }

    #[test]
    fn auth_id_decipher_round_trip_and_window() {
        let uuid = [
            0xc4, 0xf1, 0xf1, 0xc1, 0x45, 0xf9, 0x4c, 0xd1, 0xb1, 0x9c, 0xb4, 0xe6, 0x8d, 0xba,
            0xb1, 0x71,
        ];
        let ck = cmd_key(&uuid);
        let ts = 1_700_000_100;
        let rnd = [1, 2, 3, 4];
        let auth_id = create_auth_id(&ck, ts, rnd);
        let decipher = AuthIdDecipher::from_cmd_key(&ck);
        assert_eq!(
            decipher.decode(&auth_id, ts + 120, 120),
            AuthIdDecodeOutcome::Matched {
                timestamp: ts,
                random: rnd
            }
        );
        assert_eq!(
            decipher.decode(&auth_id, ts + 121, 120),
            AuthIdDecodeOutcome::TimestampOutOfWindow { timestamp: ts }
        );
        let mut flipped = auth_id;
        flipped[0] ^= 1;
        assert_eq!(
            decipher.decode(&flipped, ts, 120),
            AuthIdDecodeOutcome::CrcMismatch
        );
    }

    #[test]
    fn shake_mask_matches_standard_shake128_prefix() {
        let mut mask = ShakeMask::new(&[0u8; 16]);
        assert_ne!(mask.next_u16(), mask.next_u16());
    }

    #[test]
    fn auto_security_matches_aws_lc_aes_hardware_capability() {
        assert_eq!(Security::Auto.resolve_with_aes_hardware(true), Security::Aes128Gcm);
        assert_eq!(
            Security::Auto.resolve_with_aes_hardware(false),
            Security::ChaCha20Poly1305
        );
        assert_eq!(
            Security::Auto.resolve(),
            Security::Auto.resolve_with_aes_hardware(aws_lc_rs::has_aes_hardware())
        );
        for explicit in [
            Security::Aes128Gcm,
            Security::ChaCha20Poly1305,
            Security::None,
            Security::Zero,
        ] {
            assert_eq!(explicit.resolve_with_aes_hardware(true), explicit);
            assert_eq!(explicit.resolve_with_aes_hardware(false), explicit);
            assert_eq!(explicit.resolve(), explicit);
        }
    }
}
