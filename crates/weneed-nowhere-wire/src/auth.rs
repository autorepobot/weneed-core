// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! NW3 Shared Key validation, account identity derivation, `AuthKeys` KDF,
//! `AuthFrame` constant-time verification, and handshake timeout derivation.

use std::fmt;
use std::str::FromStr;
use std::time::Duration;

use zeroize::Zeroizing;

#[cfg(not(feature = "crypto"))]
use crate::pure_sha256::{PureSha256, constant_time_eq_pure, hmac_sha256_pure, sha256_pure};

/// Exact ASCII byte length of a validated NW3 Shared Key (`32`).
pub const SHARED_KEY_ASCII_LEN: usize = 32;

/// Exact byte length of the TLS 1.3 exporter secret (`32`).
pub const EXPORTER_LEN: usize = 32;

/// Exact wire byte length of an NW3 `AuthFrame` (`16`).
pub const AUTH_FRAME_LEN: usize = 16;

/// TLS 1.3 exporter label for NW3 connection authentication.
pub const EXPORTER_LABEL: &[u8] = b"EXPORTER-Nowhere-nw3-Auth";

/// String form of [`EXPORTER_LABEL`].
pub const EXPORTER_LABEL_STR: &str = "EXPORTER-Nowhere-nw3-Auth";

const AUTH_ROOT_SALT_LABEL: &[u8] = b"nowhere/nw3/auth-root";
const VECTOR_AUTH_INFO: &[u8] = b"vector-authentication\x01";
const EGRESS_AUTH_INFO: &[u8] = b"egress-authentication\x01";
const HANDSHAKE_TIMEOUT_LABEL: &[u8] = b"nowhere/handshake-timeout";
const ACCOUNT_ID_PREFIX: &[u8] = b"weneed-account-id:nowhere:";

const HEX_LOWER: &[u8; 16] = b"0123456789abcdef";

/// Error returned when an NW3 Shared Key is not strictly 32 lowercase hexadecimal ASCII bytes.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SharedKeyError {
    /// Input length is not 32 bytes or contains a byte outside `[0-9a-f]`.
    InvalidFormat,
}

impl fmt::Display for SharedKeyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("NW3 SharedKey must be exactly 32 lowercase hexadecimal characters")
    }
}

impl std::error::Error for SharedKeyError {}

/// Errors returned during Shared Key parsing or `AuthFrame` verification.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AuthError {
    /// Shared Key must be exactly 32 lowercase hexadecimal ASCII characters (`[0-9a-f]{32}`).
    InvalidSharedKeyFormat,
    /// `AuthFrame` slice length is not 16 bytes.
    InvalidAuthFrameLength(usize),
    /// `AuthFrame` did not match an authorized role tag.
    InvalidAuthFrame,
    /// `AuthFrame` matched `egress-authentication`, which is disabled on this Portal listener.
    EgressDisallowed,
}

impl From<SharedKeyError> for AuthError {
    fn from(_: SharedKeyError) -> Self {
        Self::InvalidSharedKeyFormat
    }
}

impl fmt::Display for AuthError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidSharedKeyFormat => {
                f.write_str("NW3 SharedKey must be exactly 32 lowercase hexadecimal characters")
            }
            Self::InvalidAuthFrameLength(len) => {
                write!(f, "invalid NW3 AuthFrame length {len} (expected 16)")
            }
            Self::InvalidAuthFrame => f.write_str("NW3 AuthFrame verification failed"),
            Self::EgressDisallowed => {
                f.write_str("NW3 Egress role authentication is not enabled on this listener")
            }
        }
    }
}

impl std::error::Error for AuthError {}

/// Validated 32-character lowercase hexadecimal ASCII NW3 Shared Key,
/// managed in zeroizing memory with redacted [`fmt::Debug`].
#[derive(Clone)]
pub struct SharedKey {
    ascii: Zeroizing<[u8; SHARED_KEY_ASCII_LEN]>,
}

impl SharedKey {
    /// Parses a 32-character lowercase hexadecimal ASCII Shared Key (`[0-9a-f]{32}`).
    ///
    /// # Errors
    /// Returns [`SharedKeyError::InvalidFormat`] if `input` is not strictly
    /// 32 lowercase hex characters.
    pub fn parse(input: &str) -> Result<Self, SharedKeyError> {
        Self::from_ascii_bytes(input.as_bytes())
    }

    /// Validates 32 ASCII bytes in `[0-9a-f]{32}` as a [`SharedKey`].
    ///
    /// # Errors
    /// Returns [`SharedKeyError::InvalidFormat`] if `bytes.len() != 32` or
    /// any byte is outside `b'0'..=b'9' | b'a'..=b'f'`.
    pub fn from_ascii_bytes(bytes: &[u8]) -> Result<Self, SharedKeyError> {
        if bytes.len() != SHARED_KEY_ASCII_LEN {
            return Err(SharedKeyError::InvalidFormat);
        }
        if !bytes
            .iter()
            .all(|&b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        {
            return Err(SharedKeyError::InvalidFormat);
        }
        let mut raw = Zeroizing::new([0u8; SHARED_KEY_ASCII_LEN]);
        raw.copy_from_slice(bytes);
        Ok(Self { ascii: raw })
    }

    /// Returns the 32 validated lowercase hexadecimal ASCII bytes used directly as KDF input.
    #[must_use]
    pub fn as_ascii_bytes(&self) -> &[u8; SHARED_KEY_ASCII_LEN] {
        &self.ascii
    }

    /// Returns the 32-character lowercase hexadecimal `&str` view of the key.
    #[must_use]
    pub fn as_str(&self) -> &str {
        std::str::from_utf8(&*self.ascii).unwrap_or("")
    }

    /// Derives the Weneed canonical inbound account identifier:
    /// `nowhere:<first 12 lowercase hex chars of SHA256("weneed-account-id:nowhere:" || key_32_ascii)>`.
    #[must_use]
    pub fn account_id(&self) -> String {
        account_id(self)
    }

    /// Derives the deterministic default handshake timeout (`3000..=30000` ms in 100 ms steps).
    #[must_use]
    pub fn derive_handshake_timeout(&self) -> Duration {
        derive_handshake_timeout(self)
    }
}

impl fmt::Debug for SharedKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SharedKey([REDACTED])")
    }
}

impl PartialEq for SharedKey {
    fn eq(&self, other: &Self) -> bool {
        ct_eq(&*self.ascii, &*other.ascii)
    }
}

impl Eq for SharedKey {}

impl FromStr for SharedKey {
    type Err = SharedKeyError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s)
    }
}

/// Computes the canonical 12-hex Nowhere account identifier for a validated [`SharedKey`]:
/// `nowhere:<first 12 lowercase hex chars of SHA256("weneed-account-id:nowhere:" || key_32_ascii)>`.
#[must_use]
pub fn account_id(shared_key: &SharedKey) -> String {
    account_id_from_ascii(shared_key.as_ascii_bytes())
}

/// Computes the canonical 12-hex Nowhere account identifier from raw ASCII key bytes:
/// `nowhere:<first 12 lowercase hex chars of SHA256("weneed-account-id:nowhere:" || key_ascii)>`.
#[must_use]
pub fn account_id_from_ascii(key_ascii: &[u8]) -> String {
    let digest_bytes = sha256_two_parts(ACCOUNT_ID_PREFIX, key_ascii);
    let mut out = String::with_capacity("nowhere:".len() + 12);
    out.push_str("nowhere:");
    for &byte in &digest_bytes[..6] {
        out.push(char::from(HEX_LOWER[usize::from(byte >> 4)]));
        out.push(char::from(HEX_LOWER[usize::from(byte & 0x0f)]));
    }
    out
}

/// Carrier transport discriminator bound into `AuthFrame`.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
#[repr(u8)]
pub enum AuthTransport {
    /// TLS 1.3 over TCP (`0x01`).
    Tls = 0x01,
    /// QUIC (`0x02`).
    Quic = 0x02,
}

impl AuthTransport {
    /// Returns the 1-byte wire discriminator (`0x01` or `0x02`).
    #[must_use]
    pub const fn wire_byte(self) -> u8 {
        self as u8
    }
}

/// Authenticated peer role selected by `AuthFrame`.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum AuthRole {
    /// Direct client forwarding role (`vector-authentication`).
    Vector,
    /// Registered remote exit role (`egress-authentication`).
    Egress,
}

/// Fixed 16-byte connection authentication tag (`AuthFrame`).
#[derive(Clone, Copy, Eq)]
pub struct AuthFrame([u8; AUTH_FRAME_LEN]);

impl AuthFrame {
    /// Wraps 16 raw wire bytes as an [`AuthFrame`].
    #[must_use]
    pub const fn from_bytes(bytes: [u8; AUTH_FRAME_LEN]) -> Self {
        Self(bytes)
    }

    /// Copies a 16-byte slice into an [`AuthFrame`].
    ///
    /// # Errors
    /// Returns [`AuthError::InvalidAuthFrameLength`] if `slice.len() != 16`.
    pub fn try_from_slice(slice: &[u8]) -> Result<Self, AuthError> {
        let arr: [u8; AUTH_FRAME_LEN] = slice
            .try_into()
            .map_err(|_| AuthError::InvalidAuthFrameLength(slice.len()))?;
        Ok(Self(arr))
    }

    /// Returns the 16-byte wire representation.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; AUTH_FRAME_LEN] {
        &self.0
    }
}

impl PartialEq for AuthFrame {
    fn eq(&self, other: &Self) -> bool {
        ct_eq(&self.0, &other.0)
    }
}

impl fmt::Debug for AuthFrame {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("AuthFrame(")?;
        for &byte in &self.0 {
            write!(f, "{byte:02x}")?;
        }
        f.write_str(")")
    }
}

/// Derived NW3 authentication root and role keys (`auth_root`, `vector_key`, `egress_key`).
#[derive(Clone)]
pub struct AuthKeys {
    salt: [u8; 32],
    auth_root: Zeroizing<[u8; 32]>,
    vector_key: Zeroizing<[u8; 32]>,
    egress_key: Zeroizing<[u8; 32]>,
}

impl AuthKeys {
    /// Derives `salt`, `auth_root`, `vector_key`, and `egress_key` from `shared_key`.
    #[must_use]
    pub fn derive(shared_key: &SharedKey) -> Self {
        let salt = sha256_one(AUTH_ROOT_SALT_LABEL);
        let auth_root = Zeroizing::new(hmac_sha256(&salt, shared_key.as_ascii_bytes()));
        let vector_key = Zeroizing::new(hmac_sha256(&*auth_root, VECTOR_AUTH_INFO));
        let egress_key = Zeroizing::new(hmac_sha256(&*auth_root, EGRESS_AUTH_INFO));

        Self {
            salt,
            auth_root,
            vector_key,
            egress_key,
        }
    }

    /// Returns `SHA256("nowhere/nw3/auth-root")`.
    #[must_use]
    pub const fn salt(&self) -> &[u8; 32] {
        &self.salt
    }

    /// Returns `auth_root = HMAC-SHA256(salt, SharedKey)`.
    #[must_use]
    pub fn auth_root(&self) -> &[u8; 32] {
        &self.auth_root
    }

    /// Returns `vector_key = HMAC-SHA256(auth_root, "vector-authentication" || 0x01)`.
    #[must_use]
    pub fn vector_key(&self) -> &[u8; 32] {
        &self.vector_key
    }

    /// Returns `egress_key = HMAC-SHA256(auth_root, "egress-authentication" || 0x01)`.
    #[must_use]
    pub fn egress_key(&self) -> &[u8; 32] {
        &self.egress_key
    }

    /// Computes the 16-byte `AuthFrame` for `role`, `transport`, and 32-byte TLS `exporter`.
    #[must_use]
    pub fn compute_frame(
        &self,
        role: AuthRole,
        transport: AuthTransport,
        exporter: &[u8; EXPORTER_LEN],
    ) -> AuthFrame {
        let role_key = match role {
            AuthRole::Vector => &*self.vector_key,
            AuthRole::Egress => &*self.egress_key,
        };
        let mut input = Zeroizing::new([0u8; 1 + EXPORTER_LEN]);
        input[0] = transport.wire_byte();
        input[1..].copy_from_slice(exporter);
        let mac = Zeroizing::new(hmac_sha256(role_key, &*input));
        let mut tag = [0u8; AUTH_FRAME_LEN];
        tag.copy_from_slice(&mac[..AUTH_FRAME_LEN]);
        AuthFrame(tag)
    }

    /// Authenticates a received 16-byte `AuthFrame` by unconditionally comparing
    /// both `Vector` and `Egress` role tags in constant time and enforcing `allow_egress`.
    ///
    /// # Errors
    /// Returns [`AuthError::EgressDisallowed`] when the tag matches `Egress` while
    /// `allow_egress == false`, or [`AuthError::InvalidAuthFrame`] otherwise.
    pub fn authenticate_frame(
        &self,
        frame: &[u8; AUTH_FRAME_LEN],
        transport: AuthTransport,
        exporter: &[u8; EXPORTER_LEN],
        allow_egress: bool,
    ) -> Result<AuthRole, AuthError> {
        let expected_vector = self.compute_frame(AuthRole::Vector, transport, exporter);
        let expected_egress = self.compute_frame(AuthRole::Egress, transport, exporter);
        let is_vector = ct_eq(frame, expected_vector.as_bytes());
        let is_egress = ct_eq(frame, expected_egress.as_bytes());
        match (is_vector, is_egress) {
            (true, false) => Ok(AuthRole::Vector),
            (false, true) if allow_egress => Ok(AuthRole::Egress),
            (false, true) => Err(AuthError::EgressDisallowed),
            (false, false) | (true, true) => Err(AuthError::InvalidAuthFrame),
        }
    }
}

impl fmt::Debug for AuthKeys {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("AuthKeys([REDACTED])")
    }
}

/// Derives the Shared Key handshake timeout:
/// `digest = HMAC-SHA256(key = SharedKey, data = "nowhere/handshake-timeout")`,
/// `val = BE64(digest[0..8])`, `3000 + 100 * (val % 271)` milliseconds.
#[must_use]
pub fn derive_handshake_timeout(shared_key: &SharedKey) -> Duration {
    derive_handshake_timeout_from_ascii(shared_key.as_ascii_bytes())
}

/// Derives the Shared Key handshake timeout directly from 32 validated ASCII bytes.
#[must_use]
pub fn derive_handshake_timeout_from_ascii(
    key_ascii: &[u8; SHARED_KEY_ASCII_LEN],
) -> Duration {
    let mac = Zeroizing::new(hmac_sha256(key_ascii, HANDSHAKE_TIMEOUT_LABEL));
    let val = u64::from_be_bytes([
        mac[0], mac[1], mac[2], mac[3], mac[4], mac[5], mac[6], mac[7],
    ]);
    let millis = 3000 + 100 * (val % 271);
    Duration::from_millis(millis)
}

#[cfg(feature = "crypto")]
fn sha256_one(data: &[u8]) -> [u8; 32] {
    let hash = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, data);
    let mut out = [0u8; 32];
    out.copy_from_slice(hash.as_ref());
    out
}

#[cfg(not(feature = "crypto"))]
fn sha256_one(data: &[u8]) -> [u8; 32] {
    sha256_pure(data)
}

#[cfg(feature = "crypto")]
fn sha256_two_parts(prefix: &[u8], suffix: &[u8]) -> [u8; 32] {
    let mut ctx = aws_lc_rs::digest::Context::new(&aws_lc_rs::digest::SHA256);
    ctx.update(prefix);
    ctx.update(suffix);
    let hash = ctx.finish();
    let mut out = [0u8; 32];
    out.copy_from_slice(hash.as_ref());
    out
}

#[cfg(not(feature = "crypto"))]
fn sha256_two_parts(prefix: &[u8], suffix: &[u8]) -> [u8; 32] {
    let mut hasher = PureSha256::new();
    hasher.update(prefix);
    hasher.update(suffix);
    hasher.finalize()
}

#[cfg(feature = "crypto")]
pub(crate) fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
    let key = aws_lc_rs::hmac::Key::new(aws_lc_rs::hmac::HMAC_SHA256, key);
    let tag = aws_lc_rs::hmac::sign(&key, data);
    let mut out = [0u8; 32];
    out.copy_from_slice(tag.as_ref());
    out
}

#[cfg(not(feature = "crypto"))]
pub(crate) fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
    hmac_sha256_pure(key, data)
}

#[cfg(feature = "crypto")]
fn ct_eq(lhs: &[u8], rhs: &[u8]) -> bool {
    aws_lc_rs::constant_time::verify_slices_are_equal(lhs, rhs).is_ok()
}

#[cfg(not(feature = "crypto"))]
fn ct_eq(lhs: &[u8], rhs: &[u8]) -> bool {
    constant_time_eq_pure(lhs, rhs)
}
