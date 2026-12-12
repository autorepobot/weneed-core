#![forbid(unsafe_code)]
// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

#![cfg_attr(
    not(test),
    forbid(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::todo,
        clippy::unimplemented,
        clippy::allow_attributes_without_reason,
    )
)]

//! Pure cryptographic and record primitives for VLESS encryption.
//!
//! This crate deliberately excludes sockets, wall-clock time, Reality, H2, and
//! Core manager state. Callers must inject a production CSPRNG.

use std::error::Error;
use std::fmt;

use aws_lc_rs::aead::{AES_256_GCM, Aad, CHACHA20_POLY1305, LessSafeKey, Nonce, UnboundKey};
use aws_lc_rs::agreement::{self, PrivateKey, UnparsedPublicKey, X25519};
use aws_lc_rs::cipher::{AES_256, EncryptingKey, EncryptionContext, UnboundCipherKey};
use aws_lc_rs::iv::{FixedLength, IV_LEN_128_BIT};
use ml_kem::ml_kem_768::{Ciphertext, DecapsulationKey, EncapsulationKey};
use ml_kem::{B32, Decapsulate, Key, KeyExport, Seed};
use zeroize::Zeroizing;

mod blake3_kdf;
mod direct_mask;
mod handshake;
mod padding;
mod record;
mod relay;

pub use direct_mask::DirectHeaderMasker;
pub use handshake::{
    CLIENT_ONE_RTT_SERVER_PREFIX_LEN, ClientHandshakeConfig, ClientHandshakeStart,
    ClientOneRttPending, ClientOneRttResult, ClientPaddingExpectation, ClientTicket,
    EstablishedCrypto, HandshakeError, HandshakeFlight, InboundBootstrap, ReuseMode,
    ServerHandshakeConfig, ServerHandshakePrelude, ServerOneRttPending, ServerOneRttResult,
    ServerTicketStore, ServerZeroRttPending, XorMode, expired_ticket_rejection,
    finish_client_one_rtt, finish_server_one_rtt, finish_server_zero_rtt, open_server_prelude,
    start_client_handshake,
};
pub use padding::{PaddingPolicy, PaddingRange, PaddingSchedule, sample_padding};
pub use record::{
    AEAD_TAG_LEN, MAX_RECORD_CIPHERTEXT_LEN, MAX_RECORD_PLAINTEXT_LEN, RECORD_HEADER_LEN,
    RecordOpener, RecordSealer, decode_record_header, encode_record_header,
};
pub use relay::{
    ClientRelayExchange, MAX_RELAY_KEYS, PublicRelayKey, SecretRelayKey, build_client_relays,
    open_client_relays,
};

/// Encoded ML-KEM-768 public-key length.
pub const MLKEM768_PUBLIC_KEY_LEN: usize = 1_184;
/// Encoded ML-KEM-768 ciphertext length.
pub const MLKEM768_CIPHERTEXT_LEN: usize = 1_088;
/// ML-KEM-768 private seed length (`d || z`).
pub const MLKEM768_SEED_LEN: usize = 64;
/// X25519 key and shared-secret length.
pub const X25519_KEY_LEN: usize = 32;
/// Symmetric shared-key length used by the protocol.
pub const SHARED_KEY_LEN: usize = 32;

/// AEAD selected for one VLESS encryption record direction.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RecordCipher {
    /// AES-256-GCM.
    Aes256Gcm,
    /// ChaCha20-Poly1305.
    ChaCha20Poly1305,
}

/// Failure from an injected random source.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RandomError;

impl fmt::Display for RandomError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("cryptographic random source failed")
    }
}

impl Error for RandomError {}

/// Minimal CSPRNG boundary used by production constructors and deterministic tests.
pub trait CryptoRandom {
    /// Fills the entire output or returns an error without exposing partial bytes.
    ///
    /// # Errors
    ///
    /// Returns [`RandomError`] when the backing CSPRNG cannot fill the whole output.
    fn fill(&mut self, output: &mut [u8]) -> Result<(), RandomError>;
}

/// Operating-system CSPRNG used by production callers.
#[derive(Debug, Default)]
pub struct SystemRandom(aws_lc_rs::rand::SystemRandom);

impl SystemRandom {
    /// Constructs the production random source.
    #[must_use]
    pub fn new() -> Self {
        Self(aws_lc_rs::rand::SystemRandom::new())
    }
}

impl CryptoRandom for SystemRandom {
    fn fill(&mut self, output: &mut [u8]) -> Result<(), RandomError> {
        use aws_lc_rs::rand::SecureRandom;

        self.0.fill(output).map_err(|_| RandomError)
    }
}

/// Error from one cryptographic primitive.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CryptoError {
    /// A supplied key, nonce, or ciphertext has the wrong encoding or length.
    InvalidInput,
    /// An authentication or key-agreement operation failed closed.
    AuthenticationFailed,
    /// The injected production random source failed.
    RandomSource,
}

impl fmt::Display for CryptoError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidInput => formatter.write_str("invalid cryptographic input"),
            Self::AuthenticationFailed => {
                formatter.write_str("cryptographic authentication failed")
            }
            Self::RandomSource => formatter.write_str("cryptographic random source failed"),
        }
    }
}

impl Error for CryptoError {}

impl From<RandomError> for CryptoError {
    fn from(_: RandomError) -> Self {
        Self::RandomSource
    }
}

/// Result of ML-KEM-768 encapsulation. Debug output never exposes its fields.
pub struct MlKem768Exchange {
    /// Encoded ciphertext sent to the decapsulating peer.
    pub ciphertext: Box<[u8; MLKEM768_CIPHERTEXT_LEN]>,
    /// Shared secret, zeroized on drop.
    pub shared_key: Zeroizing<[u8; SHARED_KEY_LEN]>,
}

impl fmt::Debug for MlKem768Exchange {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("MlKem768Exchange")
            .field("ciphertext", &"[redacted]")
            .field("shared_key", &"[redacted]")
            .finish()
    }
}

/// Expands one FIPS-203 64-byte seed and returns its encoded public key.
///
/// # Errors
///
/// Returns [`CryptoError::InvalidInput`] if the library produces an unexpected
/// encoded key length.
pub fn mlkem768_public_key_from_seed(
    seed: &[u8; MLKEM768_SEED_LEN],
) -> Result<Box<[u8; MLKEM768_PUBLIC_KEY_LEN]>, CryptoError> {
    let decapsulation_key = DecapsulationKey::from_seed(Seed::from(*seed));
    let encoded = decapsulation_key.encapsulation_key().to_bytes();
    let public_key = encoded
        .as_slice()
        .try_into()
        .map_err(|_| CryptoError::InvalidInput)?;
    Ok(Box::new(public_key))
}

/// Encapsulates to one validated ML-KEM-768 public key using injected CSPRNG bytes.
///
/// # Errors
///
/// Returns an error for an invalid encoded key, random-source failure, or an
/// unexpected primitive output length.
pub fn mlkem768_encapsulate(
    public_key: &[u8; MLKEM768_PUBLIC_KEY_LEN],
    random: &mut dyn CryptoRandom,
) -> Result<MlKem768Exchange, CryptoError> {
    let encoded = Key::<EncapsulationKey>::try_from(public_key.as_slice())
        .map_err(|_| CryptoError::InvalidInput)?;
    let encapsulation_key =
        EncapsulationKey::new(&encoded).map_err(|_| CryptoError::InvalidInput)?;
    let mut coins = Zeroizing::new([0_u8; SHARED_KEY_LEN]);
    random.fill(coins.as_mut())?;
    let (ciphertext, shared_key) = encapsulation_key.encapsulate_deterministic(&B32::from(*coins));
    let ciphertext = ciphertext
        .as_slice()
        .try_into()
        .map_err(|_| CryptoError::InvalidInput)?;
    let shared_key = shared_key
        .as_slice()
        .try_into()
        .map_err(|_| CryptoError::InvalidInput)?;
    Ok(MlKem768Exchange {
        ciphertext: Box::new(ciphertext),
        shared_key: Zeroizing::new(shared_key),
    })
}

/// Decapsulates one ML-KEM-768 ciphertext with a 64-byte private seed.
///
/// # Errors
///
/// Returns an error for an invalid ciphertext encoding or unexpected shared-key length.
pub fn mlkem768_decapsulate(
    seed: &[u8; MLKEM768_SEED_LEN],
    ciphertext: &[u8; MLKEM768_CIPHERTEXT_LEN],
) -> Result<Zeroizing<[u8; SHARED_KEY_LEN]>, CryptoError> {
    let decapsulation_key = DecapsulationKey::from_seed(Seed::from(*seed));
    let encoded =
        Ciphertext::try_from(ciphertext.as_slice()).map_err(|_| CryptoError::InvalidInput)?;
    let shared_key = decapsulation_key.decapsulate(&encoded);
    let shared_key = shared_key
        .as_slice()
        .try_into()
        .map_err(|_| CryptoError::InvalidInput)?;
    Ok(Zeroizing::new(shared_key))
}

/// Computes an X25519 public key from raw private bytes.
///
/// # Errors
///
/// Returns an error when the private key is rejected or public-key derivation fails.
pub fn x25519_public_key(
    private_key: &[u8; X25519_KEY_LEN],
) -> Result<[u8; X25519_KEY_LEN], CryptoError> {
    let private_key = PrivateKey::from_private_key(&X25519, private_key)
        .map_err(|_| CryptoError::InvalidInput)?;
    private_key
        .compute_public_key()
        .map_err(|_| CryptoError::AuthenticationFailed)?
        .as_ref()
        .try_into()
        .map_err(|_| CryptoError::InvalidInput)
}

/// Computes an X25519 shared secret and rejects invalid/all-zero agreements.
///
/// # Errors
///
/// Returns an error for an invalid private key, invalid peer key, or failed agreement.
pub fn x25519_shared_key(
    private_key: &[u8; X25519_KEY_LEN],
    peer_public_key: &[u8; X25519_KEY_LEN],
) -> Result<Zeroizing<[u8; SHARED_KEY_LEN]>, CryptoError> {
    let private_key = PrivateKey::from_private_key(&X25519, private_key)
        .map_err(|_| CryptoError::InvalidInput)?;
    let peer_public_key = UnparsedPublicKey::new(&X25519, peer_public_key);
    agreement::agree(
        &private_key,
        peer_public_key,
        CryptoError::AuthenticationFailed,
        |secret| {
            let secret = secret
                .try_into()
                .map_err(|_| CryptoError::AuthenticationFailed)?;
            Ok(Zeroizing::new(secret))
        },
    )
}

/// Runs the VLESS encryption BLAKE3 derive-key operation.
#[must_use]
pub fn derive_key(context: &str, key_material: &[u8]) -> Zeroizing<[u8; SHARED_KEY_LEN]> {
    derive_key_bytes(context.as_bytes(), key_material)
}

/// Runs the VLESS encryption BLAKE3 derive-key operation with its arbitrary-byte context.
#[must_use]
pub fn derive_key_bytes(context: &[u8], key_material: &[u8]) -> Zeroizing<[u8; SHARED_KEY_LEN]> {
    blake3_kdf::derive_key_raw_bytes(context, key_material)
}

/// Seals one testable record with an explicit nonce and authenticated header.
///
/// # Errors
///
/// Returns an error when the key is invalid or the AEAD operation fails.
pub fn seal_record(
    cipher: RecordCipher,
    derived_key: &[u8; SHARED_KEY_LEN],
    nonce: &[u8; 12],
    plaintext: &[u8],
    additional_data: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    let algorithm = match cipher {
        RecordCipher::Aes256Gcm => &AES_256_GCM,
        RecordCipher::ChaCha20Poly1305 => &CHACHA20_POLY1305,
    };
    let unbound_key =
        UnboundKey::new(algorithm, derived_key).map_err(|_| CryptoError::InvalidInput)?;
    let key = LessSafeKey::new(unbound_key);
    let mut ciphertext = Vec::with_capacity(plaintext.len() + algorithm.tag_len());
    ciphertext.extend_from_slice(plaintext);
    key.seal_in_place_append_tag(
        Nonce::assume_unique_for_key(*nonce),
        Aad::from(additional_data),
        &mut ciphertext,
    )
    .map_err(|_| CryptoError::AuthenticationFailed)?;
    Ok(ciphertext)
}

/// Opens one testable record with an explicit nonce and authenticated header.
///
/// # Errors
///
/// Returns an error when the key is invalid or ciphertext authentication fails.
pub fn open_record(
    cipher: RecordCipher,
    derived_key: &[u8; SHARED_KEY_LEN],
    nonce: &[u8; 12],
    ciphertext: &[u8],
    additional_data: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    let algorithm = match cipher {
        RecordCipher::Aes256Gcm => &AES_256_GCM,
        RecordCipher::ChaCha20Poly1305 => &CHACHA20_POLY1305,
    };
    let unbound_key =
        UnboundKey::new(algorithm, derived_key).map_err(|_| CryptoError::InvalidInput)?;
    let key = LessSafeKey::new(unbound_key);
    let mut plaintext = ciphertext.to_vec();
    let length = key
        .open_in_place(
            Nonce::assume_unique_for_key(*nonce),
            Aad::from(additional_data),
            &mut plaintext,
        )
        .map_err(|_| CryptoError::AuthenticationFailed)?
        .len();
    plaintext.truncate(length);
    Ok(plaintext)
}

/// Applies the BLAKE3-derived AES-256-CTR header mask.
///
/// # Errors
///
/// Returns an error when the derived AES key or CTR operation is rejected.
pub fn mask_headers(
    key_material: &[u8],
    iv: &[u8; 16],
    headers: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    let derived_key = derive_key("VLESS", key_material);
    aes_ctr_xor(&derived_key, iv, headers)
}

/// Applies the AES-CTR mask beginning at a byte offset in the same stream.
///
/// # Errors
///
/// Returns an error for counter overflow or a rejected AES-CTR operation.
pub fn mask_bytes_at_offset(
    key_material: &[u8],
    iv: &[u8; 16],
    offset: u64,
    bytes: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    let derived_key = derive_key("VLESS", key_material);
    let block_offset = offset / 16;
    let within_block = usize::try_from(offset % 16).map_err(|_| CryptoError::InvalidInput)?;
    let counter = u128::from_be_bytes(*iv)
        .checked_add(u128::from(block_offset))
        .ok_or(CryptoError::InvalidInput)?
        .to_be_bytes();
    let mut prefixed = vec![0_u8; within_block];
    prefixed.extend_from_slice(bytes);
    let masked = aes_ctr_xor(&derived_key, &counter, &prefixed)?;
    masked
        .get(within_block..)
        .map(<[u8]>::to_vec)
        .ok_or(CryptoError::InvalidInput)
}

fn aes_ctr_xor(
    derived_key: &[u8; SHARED_KEY_LEN],
    iv: &[u8; 16],
    bytes: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    let unbound_key = UnboundCipherKey::new(&AES_256, derived_key.as_slice())
        .map_err(|_| CryptoError::InvalidInput)?;
    let key = EncryptingKey::ctr(unbound_key).map_err(|_| CryptoError::InvalidInput)?;
    let context = EncryptionContext::Iv128(FixedLength::<IV_LEN_128_BIT>::from(iv));
    let mut output = bytes.to_vec();
    key.less_safe_encrypt(&mut output, context)
        .map_err(|_| CryptoError::AuthenticationFailed)?;
    Ok(output)
}

/// Stateful header-only mask used by VLESS encryption `random` mode.
pub struct HeaderMasker {
    key_material: Zeroizing<Vec<u8>>,
    iv: [u8; 16],
    offset: u64,
}

impl HeaderMasker {
    /// Creates a new mask stream at offset zero.
    #[must_use]
    pub fn new(key_material: &[u8], iv: &[u8; 16]) -> Self {
        Self {
            key_material: Zeroizing::new(key_material.to_vec()),
            iv: *iv,
            offset: 0,
        }
    }

    /// Masks or unmasks exactly one record header and advances by five bytes only.
    ///
    /// # Errors
    ///
    /// Returns an error when the AES-CTR operation fails or the stream offset overflows.
    pub fn apply(&mut self, header: &mut [u8; RECORD_HEADER_LEN]) -> Result<(), CryptoError> {
        self.apply_bytes(header)
    }

    /// Retains the current CTR offset while switching to fragmented TLS records.
    #[must_use]
    pub fn into_direct(self) -> DirectHeaderMasker {
        DirectHeaderMasker::new(self)
    }

    pub(crate) fn apply_bytes(&mut self, bytes: &mut [u8]) -> Result<(), CryptoError> {
        let next_offset = self
            .offset
            .checked_add(u64::try_from(bytes.len()).map_err(|_| CryptoError::InvalidInput)?)
            .ok_or(CryptoError::InvalidInput)?;
        let masked = mask_bytes_at_offset(&self.key_material, &self.iv, self.offset, bytes)?;
        bytes.copy_from_slice(&masked);
        self.offset = next_offset;
        Ok(())
    }
}

impl fmt::Debug for HeaderMasker {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("HeaderMasker")
            .field("key_material", &"[redacted]")
            .field("iv", &"[redacted]")
            .field("offset", &self.offset)
            .finish()
    }
}
