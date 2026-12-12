// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::fmt;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use aws_lc_rs::aead::{AES_256_GCM, Aad, LessSafeKey, Nonce, UnboundKey};
use aws_lc_rs::hkdf::{HKDF_SHA256, Salt};
use rustls::client::{ClientHelloSessionIdContext, ClientHelloSessionIdProvider};
use rustls::{Error, NamedGroup};
use zeroize::Zeroizing;

use crate::auth_state::SharedAuthKeyState;

const MAX_SHORT_ID_LEN: usize = 8;
const REALITY_INFO: &[u8] = b"REALITY";
const CLIENT_HELLO_RANDOM_OFFSET: usize = 6;
const SESSION_ID_LENGTH_OFFSET: usize = 38;
const SESSION_ID_OFFSET: usize = 39;
const SESSION_ID_LEN: usize = 32;
const SESSION_ID_LEN_U8: u8 = 32;

/// An error returned by a Reality client time source.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum UnixTimeError {
    /// The current time predates the Unix epoch.
    BeforeUnixEpoch,
}

impl fmt::Display for UnixTimeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::BeforeUnixEpoch => f.write_str("time predates the Unix epoch"),
        }
    }
}

impl std::error::Error for UnixTimeError {}

/// Supplies Unix time for a Reality `ClientHello`.
pub trait UnixTimeSource: fmt::Debug + Send + Sync {
    /// Returns whole seconds since the Unix epoch.
    ///
    /// # Errors
    ///
    /// Returns an error when the source cannot represent the current time as
    /// seconds since the Unix epoch.
    fn unix_seconds(&self) -> Result<u64, UnixTimeError>;
}

/// Uses the operating system wall clock.
#[derive(Debug, Default)]
pub struct SystemUnixTime;

impl UnixTimeSource for SystemUnixTime {
    fn unix_seconds(&self) -> Result<u64, UnixTimeError> {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|duration| duration.as_secs())
            .map_err(|_| UnixTimeError::BeforeUnixEpoch)
    }
}

/// A local Reality `ClientHello` authentication error.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum RealityAuthError {
    /// Reality short IDs occupy at most the final eight plaintext bytes.
    ShortIdTooLong { actual: usize },
    /// The configured time source failed.
    Time(UnixTimeError),
    /// Reality's on-wire timestamp is an unsigned 32-bit integer.
    TimestampOutOfRange { actual: u64 },
    /// Rustls did not provide the exact zero-session-ID `ClientHello` contract.
    InvalidClientHello(&'static str),
    /// The active TLS exchange cannot perform the required extra X25519 ECDH.
    ReusableX25519Unavailable,
    /// X25519 rejected the configured peer public key.
    KeyAgreementFailed,
    /// HKDF-SHA256 failed to derive an AES-256 key.
    KeyDerivationFailed,
    /// AES-256-GCM failed to seal the authentication plaintext.
    EncryptionFailed,
    /// AES-GCM produced an unexpected output length.
    InvalidCiphertextLength { actual: usize },
    /// A connection-scoped authentication state was reused.
    AuthStateAlreadyInitialized,
    /// Reality certificate verification requires an X.509 fallback verifier.
    RawPublicKeyFallbackUnsupported,
    /// ML-DSA-65 verifying keys have a fixed FIPS 204 encoding length.
    InvalidMldsa65VerifyKeyLength { actual: usize },
}

impl fmt::Display for RealityAuthError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ShortIdTooLong { actual } => {
                write!(
                    f,
                    "short ID is {actual} bytes; maximum is {MAX_SHORT_ID_LEN}"
                )
            }
            Self::Time(error) => write!(f, "time source failed: {error}"),
            Self::TimestampOutOfRange { actual } => {
                write!(f, "Unix timestamp {actual} does not fit in 32 bits")
            }
            Self::InvalidClientHello(reason) => write!(f, "invalid ClientHello: {reason}"),
            Self::ReusableX25519Unavailable => {
                f.write_str("active TLS exchange has no reusable X25519 component")
            }
            Self::KeyAgreementFailed => f.write_str("Reality X25519 agreement failed"),
            Self::KeyDerivationFailed => f.write_str("Reality HKDF derivation failed"),
            Self::EncryptionFailed => f.write_str("Reality AES-GCM encryption failed"),
            Self::InvalidCiphertextLength { actual } => {
                write!(
                    f,
                    "Reality ciphertext is {actual} bytes; expected {SESSION_ID_LEN}"
                )
            }
            Self::AuthStateAlreadyInitialized => {
                f.write_str("Reality authentication state is already initialized")
            }
            Self::RawPublicKeyFallbackUnsupported => {
                f.write_str("Reality does not support a raw-public-key fallback verifier")
            }
            Self::InvalidMldsa65VerifyKeyLength { actual } => {
                write!(
                    f,
                    "ML-DSA-65 verifying key is {actual} bytes; expected 1952"
                )
            }
        }
    }
}

impl std::error::Error for RealityAuthError {}

impl From<UnixTimeError> for RealityAuthError {
    fn from(value: UnixTimeError) -> Self {
        Self::Time(value)
    }
}

/// Produces Xray-compatible Reality authentication in the `ClientHello` session ID.
pub struct RealitySessionIdProvider {
    client_version: [u8; 3],
    server_public_key: [u8; 32],
    short_id: Zeroizing<[u8; MAX_SHORT_ID_LEN]>,
    short_id_len: usize,
    time_source: Arc<dyn UnixTimeSource>,
    auth_state: Option<Arc<SharedAuthKeyState>>,
}

impl fmt::Debug for RealitySessionIdProvider {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RealitySessionIdProvider")
            .field("client_version", &self.client_version)
            .field("server_public_key", &"[redacted]")
            .field("short_id_len", &self.short_id_len)
            .field("time_source", &self.time_source)
            .field("auth_state", &self.auth_state)
            .finish_non_exhaustive()
    }
}

impl RealitySessionIdProvider {
    /// Creates a provider backed by the operating system wall clock.
    ///
    /// # Errors
    ///
    /// Returns [`RealityAuthError::ShortIdTooLong`] when `short_id` exceeds
    /// Reality's eight-byte field.
    pub fn new(
        client_version: [u8; 3],
        server_public_key: [u8; 32],
        short_id: &[u8],
    ) -> Result<Self, RealityAuthError> {
        Self::with_time_source(
            client_version,
            server_public_key,
            short_id,
            Arc::new(SystemUnixTime),
        )
    }

    /// Creates a provider with an injectable time source for deterministic tests.
    ///
    /// # Errors
    ///
    /// Returns [`RealityAuthError::ShortIdTooLong`] when `short_id` exceeds
    /// Reality's eight-byte field.
    pub fn with_time_source(
        client_version: [u8; 3],
        server_public_key: [u8; 32],
        short_id: &[u8],
        time_source: Arc<dyn UnixTimeSource>,
    ) -> Result<Self, RealityAuthError> {
        Self::build(
            client_version,
            server_public_key,
            short_id,
            time_source,
            None,
        )
    }

    pub(crate) fn with_time_source_and_auth_state(
        client_version: [u8; 3],
        server_public_key: [u8; 32],
        short_id: &[u8],
        time_source: Arc<dyn UnixTimeSource>,
        auth_state: Arc<SharedAuthKeyState>,
    ) -> Result<Self, RealityAuthError> {
        Self::build(
            client_version,
            server_public_key,
            short_id,
            time_source,
            Some(auth_state),
        )
    }

    fn build(
        client_version: [u8; 3],
        server_public_key: [u8; 32],
        short_id: &[u8],
        time_source: Arc<dyn UnixTimeSource>,
        auth_state: Option<Arc<SharedAuthKeyState>>,
    ) -> Result<Self, RealityAuthError> {
        if short_id.len() > MAX_SHORT_ID_LEN {
            return Err(RealityAuthError::ShortIdTooLong {
                actual: short_id.len(),
            });
        }

        let mut padded_short_id = Zeroizing::new([0u8; MAX_SHORT_ID_LEN]);
        if let Some(dest) = padded_short_id.get_mut(..short_id.len()) {
            dest.copy_from_slice(short_id);
        }
        Ok(Self {
            client_version,
            server_public_key,
            short_id: padded_short_id,
            short_id_len: short_id.len(),
            time_source,
            auth_state,
        })
    }

    fn produce_session_id(
        &self,
        context: &ClientHelloSessionIdContext<'_>,
    ) -> Result<[u8; SESSION_ID_LEN], RealityAuthError> {
        validate_client_hello(context)?;
        if context.extra_key_exchange_group() != Some(NamedGroup::X25519) {
            return Err(RealityAuthError::ReusableX25519Unavailable);
        }

        let shared_secret = context
            .derive_extra_secret(&self.server_public_key)
            .map_err(|_| RealityAuthError::KeyAgreementFailed)?;
        let timestamp = self.time_source.unix_seconds()?;
        let timestamp = u32::try_from(timestamp)
            .map_err(|_| RealityAuthError::TimestampOutOfRange { actual: timestamp })?;

        let [v0, v1, v2] = self.client_version;
        let [t0, t1, t2, t3] = timestamp.to_be_bytes();
        let [s0, s1, s2, s3, s4, s5, s6, s7] = *self.short_id;
        let plaintext = Zeroizing::new([
            v0, v1, v2, 0, t0, t1, t2, t3, s0, s1, s2, s3, s4, s5, s6, s7,
        ]);

        let random = context.random();
        let (salt_bytes, nonce_bytes) = random.split_at(20);
        let salt = Salt::new(HKDF_SHA256, salt_bytes);
        let pseudo_random_key = salt.extract(shared_secret.secret_bytes());
        let key_material = pseudo_random_key
            .expand(&[REALITY_INFO], &AES_256_GCM)
            .map_err(|_| RealityAuthError::KeyDerivationFailed)?;
        let mut auth_key = Zeroizing::new([0u8; 32]);
        key_material
            .fill(auth_key.as_mut())
            .map_err(|_| RealityAuthError::KeyDerivationFailed)?;
        let key = LessSafeKey::new(
            UnboundKey::new(&AES_256_GCM, auth_key.as_ref())
                .map_err(|_| RealityAuthError::KeyDerivationFailed)?,
        );
        let nonce = Nonce::try_assume_unique_for_key(nonce_bytes)
            .map_err(|_| RealityAuthError::EncryptionFailed)?;

        let mut ciphertext = Zeroizing::new(Vec::with_capacity(SESSION_ID_LEN));
        ciphertext.extend_from_slice(plaintext.as_ref());
        key.seal_in_place_append_tag(
            nonce,
            Aad::from(context.encoded_client_hello()),
            &mut *ciphertext,
        )
        .map_err(|_| RealityAuthError::EncryptionFailed)?;

        let actual = ciphertext.len();
        let session_id = ciphertext
            .as_slice()
            .try_into()
            .map_err(|_| RealityAuthError::InvalidCiphertextLength { actual })?;
        if let Some(auth_state) = &self.auth_state {
            auth_state
                .publish(auth_key)
                .map_err(|_| RealityAuthError::AuthStateAlreadyInitialized)?;
        }
        Ok(session_id)
    }
}

impl ClientHelloSessionIdProvider for RealitySessionIdProvider {
    fn session_id(&self, context: ClientHelloSessionIdContext<'_>) -> Result<[u8; 32], Error> {
        self.produce_session_id(&context)
            .map_err(|error| Error::General(format!("Reality ClientHello authentication: {error}")))
    }
}

fn validate_client_hello(
    context: &ClientHelloSessionIdContext<'_>,
) -> Result<(), RealityAuthError> {
    let encoded = context.encoded_client_hello();
    let Some(header) = encoded.get(..SESSION_ID_OFFSET + SESSION_ID_LEN) else {
        return Err(RealityAuthError::InvalidClientHello("message is too short"));
    };
    if header.first() != Some(&1) {
        return Err(RealityAuthError::InvalidClientHello(
            "message is not a ClientHello",
        ));
    }
    if header.get(CLIENT_HELLO_RANDOM_OFFSET..SESSION_ID_LENGTH_OFFSET)
        != Some(context.random().as_slice())
    {
        return Err(RealityAuthError::InvalidClientHello(
            "random does not match the encoded message",
        ));
    }
    if header.get(SESSION_ID_LENGTH_OFFSET) != Some(&SESSION_ID_LEN_U8) {
        return Err(RealityAuthError::InvalidClientHello(
            "legacy session ID is not 32 bytes",
        ));
    }
    if header
        .get(SESSION_ID_OFFSET..SESSION_ID_OFFSET + SESSION_ID_LEN)
        .is_none_or(|session_id| session_id.iter().any(|byte| *byte != 0))
    {
        return Err(RealityAuthError::InvalidClientHello(
            "legacy session ID is not zero-filled",
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Debug)]
    struct FixedTime(u64);

    impl UnixTimeSource for FixedTime {
        fn unix_seconds(&self) -> Result<u64, UnixTimeError> {
            Ok(self.0)
        }
    }

    #[test]
    fn rejects_short_ids_larger_than_eight_bytes() {
        let result = RealitySessionIdProvider::with_time_source(
            [26, 6, 27],
            [7; 32],
            &[0; 9],
            Arc::new(FixedTime(1)),
        );
        assert!(matches!(
            result,
            Err(RealityAuthError::ShortIdTooLong { actual: 9 })
        ));
    }
}
