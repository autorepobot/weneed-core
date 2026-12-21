// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::fmt;

use zeroize::Zeroizing;

use crate::{
    CryptoError, RecordCipher, SHARED_KEY_LEN, derive_key_bytes, open_record, seal_record,
};

/// Fixed VLESS encryption record-header length.
pub const RECORD_HEADER_LEN: usize = 5;
/// Authentication tag length for both supported record ciphers.
pub const AEAD_TAG_LEN: usize = 16;
/// Maximum locally emitted payload, independent of the peer's larger
/// ciphertext acceptance limit. A carrier can request smaller records.
pub const MAX_RECORD_PLAINTEXT_LEN: usize = 16 * 1024;
/// Largest ciphertext length accepted by the VLESS encryption reader.
pub const MAX_RECORD_CIPHERTEXT_LEN: usize = 16_640;

const _: () = assert!(MAX_RECORD_PLAINTEXT_LEN + AEAD_TAG_LEN <= MAX_RECORD_CIPHERTEXT_LEN);

const MIN_RECORD_CIPHERTEXT_LEN: usize = AEAD_TAG_LEN + 1;
const MAX_NONCE: [u8; 12] = [u8::MAX; 12];

/// Encodes the TLS-shaped authenticated VLESS encryption record header.
///
/// # Errors
///
/// Returns [`CryptoError::InvalidInput`] when the ciphertext length is outside
/// the protocol's authenticated record bounds.
pub fn encode_record_header(ciphertext_len: usize) -> Result<[u8; RECORD_HEADER_LEN], CryptoError> {
    if !(MIN_RECORD_CIPHERTEXT_LEN..=MAX_RECORD_CIPHERTEXT_LEN).contains(&ciphertext_len) {
        return Err(CryptoError::InvalidInput);
    }
    let length = u16::try_from(ciphertext_len).map_err(|_| CryptoError::InvalidInput)?;
    let [high, low] = length.to_be_bytes();
    Ok([23, 3, 3, high, low])
}

/// Decodes and validates the TLS-shaped authenticated VLESS encryption record header.
///
/// # Errors
///
/// Returns [`CryptoError::InvalidInput`] for the wrong content type, version,
/// or ciphertext length.
pub fn decode_record_header(header: &[u8; RECORD_HEADER_LEN]) -> Result<usize, CryptoError> {
    let length = usize::from(u16::from_be_bytes([header[3], header[4]]));
    if header[..3] != [23, 3, 3]
        || !(MIN_RECORD_CIPHERTEXT_LEN..=MAX_RECORD_CIPHERTEXT_LEN).contains(&length)
    {
        return Err(CryptoError::InvalidInput);
    }
    Ok(length)
}

/// Stateful VLESS encryption record sealer. Debug never exposes key or context material.
pub struct RecordSealer {
    cipher: RecordCipher,
    united_key: Zeroizing<Vec<u8>>,
    derived_key: Zeroizing<[u8; SHARED_KEY_LEN]>,
    nonce: [u8; 12],
}

impl RecordSealer {
    /// Creates one direction from its exact binary transcript context and united key.
    #[must_use]
    pub fn new(cipher: RecordCipher, context: &[u8], united_key: &[u8]) -> Self {
        Self {
            cipher,
            united_key: Zeroizing::new(united_key.to_vec()),
            derived_key: derive_key_bytes(context, united_key),
            nonce: [0; 12],
        }
    }

    /// Creates one direction after `sequence` prior AEAD messages used the same key.
    ///
    /// # Errors
    ///
    /// Returns [`CryptoError::InvalidInput`] when `sequence` does not fit the
    /// protocol's 96-bit nonce space.
    pub fn new_with_sequence(
        cipher: RecordCipher,
        context: &[u8],
        united_key: &[u8],
        sequence: u128,
    ) -> Result<Self, CryptoError> {
        Ok(Self {
            cipher,
            united_key: Zeroizing::new(united_key.to_vec()),
            derived_key: derive_key_bytes(context, united_key),
            nonce: nonce_from_sequence(sequence)?,
        })
    }

    /// Seals one non-empty writer chunk and returns header followed by ciphertext and tag.
    ///
    /// # Errors
    ///
    /// Returns an error for an empty or oversized plaintext, invalid record
    /// length, or AEAD sealing failure.
    pub fn seal_next(&mut self, plaintext: &[u8]) -> Result<Vec<u8>, CryptoError> {
        if plaintext.is_empty() || plaintext.len() > MAX_RECORD_PLAINTEXT_LEN {
            return Err(CryptoError::InvalidInput);
        }
        let rekey_after_record = self.nonce == MAX_NONCE;
        increment_nonce(&mut self.nonce);
        let header = encode_record_header(plaintext.len() + AEAD_TAG_LEN)?;
        let ciphertext = seal_record(
            self.cipher,
            &self.derived_key,
            &self.nonce,
            plaintext,
            &header,
        )?;
        let mut record = Vec::with_capacity(RECORD_HEADER_LEN + ciphertext.len());
        record.extend_from_slice(&header);
        record.extend_from_slice(&ciphertext);
        if rekey_after_record {
            self.derived_key = derive_key_bytes(&record, &self.united_key);
            self.nonce = [0; 12];
        }
        Ok(record)
    }
}

impl fmt::Debug for RecordSealer {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("RecordSealer")
            .field("cipher", &self.cipher)
            .field("united_key", &"[redacted]")
            .field("derived_key", &"[redacted]")
            .field("nonce", &"[redacted]")
            .finish()
    }
}

/// Stateful VLESS encryption record opener. Debug never exposes key or context material.
pub struct RecordOpener {
    cipher: RecordCipher,
    united_key: Zeroizing<Vec<u8>>,
    derived_key: Zeroizing<[u8; SHARED_KEY_LEN]>,
    nonce: [u8; 12],
}

impl RecordOpener {
    /// Creates one direction from its exact binary transcript context and united key.
    #[must_use]
    pub fn new(cipher: RecordCipher, context: &[u8], united_key: &[u8]) -> Self {
        Self {
            cipher,
            united_key: Zeroizing::new(united_key.to_vec()),
            derived_key: derive_key_bytes(context, united_key),
            nonce: [0; 12],
        }
    }

    /// Creates one direction after `sequence` prior AEAD messages used the same key.
    ///
    /// # Errors
    ///
    /// Returns [`CryptoError::InvalidInput`] when `sequence` does not fit the
    /// protocol's 96-bit nonce space.
    pub fn new_with_sequence(
        cipher: RecordCipher,
        context: &[u8],
        united_key: &[u8],
        sequence: u128,
    ) -> Result<Self, CryptoError> {
        Ok(Self {
            cipher,
            united_key: Zeroizing::new(united_key.to_vec()),
            derived_key: derive_key_bytes(context, united_key),
            nonce: nonce_from_sequence(sequence)?,
        })
    }

    /// Opens one exact header-plus-ciphertext record and fails closed on every mismatch.
    ///
    /// # Errors
    ///
    /// Returns an error for a malformed header, inconsistent record length,
    /// or failed AEAD authentication.
    pub fn open_next(&mut self, record: &[u8]) -> Result<Vec<u8>, CryptoError> {
        let Some((header_bytes, ciphertext)) = record.split_at_checked(RECORD_HEADER_LEN) else {
            return Err(CryptoError::InvalidInput);
        };
        let header: &[u8; RECORD_HEADER_LEN] = header_bytes
            .try_into()
            .map_err(|_| CryptoError::InvalidInput)?;
        let ciphertext_len = decode_record_header(header)?;
        if ciphertext.len() != ciphertext_len {
            return Err(CryptoError::InvalidInput);
        }
        let rekey_after_record = self.nonce == MAX_NONCE;
        increment_nonce(&mut self.nonce);
        let plaintext = open_record(
            self.cipher,
            &self.derived_key,
            &self.nonce,
            ciphertext,
            header,
        )?;
        if rekey_after_record {
            self.derived_key = derive_key_bytes(record, &self.united_key);
            self.nonce = [0; 12];
        }
        Ok(plaintext)
    }
}

impl fmt::Debug for RecordOpener {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("RecordOpener")
            .field("cipher", &self.cipher)
            .field("united_key", &"[redacted]")
            .field("derived_key", &"[redacted]")
            .field("nonce", &"[redacted]")
            .finish()
    }
}

fn increment_nonce(nonce: &mut [u8; 12]) {
    for byte in nonce.iter_mut().rev() {
        *byte = byte.wrapping_add(1);
        if *byte != 0 {
            break;
        }
    }
}

fn nonce_from_sequence(sequence: u128) -> Result<[u8; 12], CryptoError> {
    if sequence >= (1_u128 << 96) {
        return Err(CryptoError::InvalidInput);
    }
    let encoded = sequence.to_be_bytes();
    encoded[4..]
        .try_into()
        .map_err(|_| CryptoError::InvalidInput)
}

#[cfg(test)]
mod tests {
    use super::*;

    const UNITED_KEY: [u8; 96] = [0x5a; 96];

    #[test]
    fn local_send_limit_does_not_expand_the_peer_record_limit() {
        let mut sender = RecordSealer::new(RecordCipher::Aes256Gcm, b"local", &UNITED_KEY);
        assert_eq!(
            sender.seal_next(&vec![3; MAX_RECORD_PLAINTEXT_LEN + 1]),
            Err(CryptoError::InvalidInput)
        );
        let frame = sender.seal_next(&vec![3; MAX_RECORD_PLAINTEXT_LEN]).expect("maximum frame");
        assert_eq!(frame.len(), 16_384 + AEAD_TAG_LEN + RECORD_HEADER_LEN);
        assert_eq!(MAX_RECORD_CIPHERTEXT_LEN, 16_640);
        assert!(encode_record_header(MAX_RECORD_CIPHERTEXT_LEN + 1).is_err());
    }

    #[test]
    fn record_round_trip_and_mutations_fail_closed_for_both_ciphers() {
        for cipher in [RecordCipher::Aes256Gcm, RecordCipher::ChaCha20Poly1305] {
            let mut sealer = RecordSealer::new(cipher, b"binary\0\xffcontext", &UNITED_KEY);
            let mut opener = RecordOpener::new(cipher, b"binary\0\xffcontext", &UNITED_KEY);
            let first = sealer.seal_next(b"first").unwrap();
            let second = sealer
                .seal_next(&vec![7; MAX_RECORD_PLAINTEXT_LEN])
                .unwrap();
            assert_eq!(opener.open_next(&first).unwrap(), b"first");
            assert_eq!(
                opener.open_next(&second).unwrap(),
                vec![7; MAX_RECORD_PLAINTEXT_LEN]
            );

            let mut mutated = first;
            *mutated.last_mut().unwrap() ^= 1;
            let mut fresh = RecordOpener::new(cipher, b"binary\0\xffcontext", &UNITED_KEY);
            assert_eq!(
                fresh.open_next(&mutated),
                Err(CryptoError::AuthenticationFailed)
            );
        }
    }

    #[test]
    fn nonce_wrap_rekeys_both_directions_from_the_same_encrypted_record() {
        let mut sealer = RecordSealer::new(RecordCipher::Aes256Gcm, b"ctx", &UNITED_KEY);
        let mut opener = RecordOpener::new(RecordCipher::Aes256Gcm, b"ctx", &UNITED_KEY);
        sealer.nonce = MAX_NONCE;
        opener.nonce = MAX_NONCE;
        let boundary = sealer.seal_next(b"boundary").unwrap();
        assert_eq!(opener.open_next(&boundary).unwrap(), b"boundary");
        let after = sealer.seal_next(b"after").unwrap();
        assert_eq!(opener.open_next(&after).unwrap(), b"after");
    }

    #[test]
    fn header_and_size_bounds_are_exact() {
        assert_eq!(
            decode_record_header(&encode_record_header(17).unwrap()).unwrap(),
            17
        );
        assert_eq!(
            decode_record_header(&encode_record_header(16_640).unwrap()).unwrap(),
            16_640
        );
        assert_eq!(encode_record_header(16), Err(CryptoError::InvalidInput));
        assert_eq!(encode_record_header(16_641), Err(CryptoError::InvalidInput));
    }

    #[test]
    fn debug_redacts_all_record_state() {
        let sealer = RecordSealer::new(RecordCipher::Aes256Gcm, b"ctx", &UNITED_KEY);
        let rendered = format!("{sealer:?}");
        assert!(rendered.contains("[redacted]"));
        assert!(!rendered.contains("5a5a"));
    }
}
