// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::fmt;

use aws_lc_rs::constant_time;
use zeroize::Zeroizing;

use crate::{
    CryptoError, CryptoRandom, MLKEM768_CIPHERTEXT_LEN, MLKEM768_PUBLIC_KEY_LEN, MLKEM768_SEED_LEN,
    SHARED_KEY_LEN, X25519_KEY_LEN, mask_bytes_at_offset, mlkem768_decapsulate,
    mlkem768_encapsulate, mlkem768_public_key_from_seed, x25519_public_key, x25519_shared_key,
};

/// Hard upper bound for chained long-term keys in one handshake.
pub const MAX_RELAY_KEYS: usize = 64;

const LINK_HASH_LEN: usize = 32;

/// One client-side long-term public relay key.
#[derive(Clone, Eq, PartialEq)]
pub enum PublicRelayKey {
    /// Raw X25519 public key.
    X25519([u8; X25519_KEY_LEN]),
    /// FIPS-203 ML-KEM-768 encapsulation key.
    MlKem768(Box<[u8; MLKEM768_PUBLIC_KEY_LEN]>),
}

impl PublicRelayKey {
    /// Returns the exact VLESS encryption wire encoding.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8] {
        match self {
            Self::X25519(key) => key,
            Self::MlKem768(key) => key.as_slice(),
        }
    }

    /// Number of client relay bytes emitted for this key.
    #[must_use]
    pub const fn relay_len(&self) -> usize {
        match self {
            Self::X25519(_) => X25519_KEY_LEN,
            Self::MlKem768(_) => MLKEM768_CIPHERTEXT_LEN,
        }
    }
}

impl fmt::Debug for PublicRelayKey {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let kind = match self {
            Self::X25519(_) => "X25519",
            Self::MlKem768(_) => "ML-KEM-768",
        };
        formatter
            .debug_struct("PublicRelayKey")
            .field("kind", &kind)
            .field("bytes", &"[redacted]")
            .finish()
    }
}

/// One server-side long-term relay secret.
#[derive(Clone)]
pub enum SecretRelayKey {
    /// Raw X25519 private key.
    X25519(Zeroizing<[u8; X25519_KEY_LEN]>),
    /// FIPS-203 ML-KEM-768 `d || z` seed.
    MlKem768(Zeroizing<[u8; MLKEM768_SEED_LEN]>),
}

impl SecretRelayKey {
    fn public_key(&self) -> Result<PublicRelayKey, CryptoError> {
        match self {
            Self::X25519(key) => x25519_public_key(key).map(PublicRelayKey::X25519),
            Self::MlKem768(seed) => {
                mlkem768_public_key_from_seed(seed).map(PublicRelayKey::MlKem768)
            }
        }
    }

    /// Number of client relay bytes consumed for this key.
    #[must_use]
    pub const fn relay_len(&self) -> usize {
        match self {
            Self::X25519(_) => X25519_KEY_LEN,
            Self::MlKem768(_) => MLKEM768_CIPHERTEXT_LEN,
        }
    }
}

impl fmt::Debug for SecretRelayKey {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let kind = match self {
            Self::X25519(_) => "X25519",
            Self::MlKem768(_) => "ML-KEM-768",
        };
        formatter
            .debug_struct("SecretRelayKey")
            .field("kind", &kind)
            .field("bytes", &"[redacted]")
            .finish()
    }
}

/// Encoded client relay chain plus its final long-term shared key.
pub struct ClientRelayExchange {
    iv: [u8; 16],
    encoded_relays: Vec<u8>,
    final_shared_key: Zeroizing<[u8; SHARED_KEY_LEN]>,
}

impl ClientRelayExchange {
    /// Per-connection handshake IV.
    #[must_use]
    pub const fn iv(&self) -> &[u8; 16] {
        &self.iv
    }

    /// Exact relay bytes following the IV.
    #[must_use]
    pub fn encoded_relays(&self) -> &[u8] {
        &self.encoded_relays
    }

    /// Final shared key, retained only for the remaining handshake scope.
    #[must_use]
    pub fn final_shared_key(&self) -> &[u8; SHARED_KEY_LEN] {
        &self.final_shared_key
    }
}

impl fmt::Debug for ClientRelayExchange {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ClientRelayExchange")
            .field("iv", &"[redacted]")
            .field("encoded_relays", &"[redacted]")
            .field("relay_bytes", &self.encoded_relays.len())
            .field("final_shared_key", &"[redacted]")
            .finish()
    }
}

/// Builds chained long-term relay bytes using an injected CSPRNG.
///
/// # Errors
///
/// Returns an error for an invalid key set, random-source failure, malformed
/// public key, key-agreement failure, or bounded-length overflow.
pub fn build_client_relays(
    keys: &[PublicRelayKey],
    xor_public: bool,
    random: &mut dyn CryptoRandom,
) -> Result<ClientRelayExchange, CryptoError> {
    validate_key_count(keys.len())?;
    let encoded_len = relay_wire_len(keys.iter().map(PublicRelayKey::relay_len))?;
    let mut iv = [0_u8; 16];
    random.fill(&mut iv)?;
    let mut encoded_relays = vec![0_u8; encoded_len];
    let mut cursor = 0_usize;
    let mut previous_shared: Option<Zeroizing<[u8; SHARED_KEY_LEN]>> = None;
    let mut final_shared = None;

    for (index, key) in keys.iter().enumerate() {
        let (mut relay, shared) = match key {
            PublicRelayKey::X25519(peer_public) => {
                let mut private = Zeroizing::new([0_u8; X25519_KEY_LEN]);
                random.fill(private.as_mut())?;
                let public = x25519_public_key(&private)?;
                let shared = x25519_shared_key(&private, peer_public)?;
                (public.to_vec(), shared)
            }
            PublicRelayKey::MlKem768(peer_public) => {
                let exchange = mlkem768_encapsulate(peer_public, random)?;
                (exchange.ciphertext.to_vec(), exchange.shared_key)
            }
        };

        if xor_public {
            relay = mask_bytes_at_offset(key.as_bytes(), &iv, 0, &relay)?;
        }
        if let Some(previous) = previous_shared.as_ref() {
            let head = relay.get_mut(..32).ok_or(CryptoError::InvalidInput)?;
            let linked =
                mask_bytes_at_offset(previous.as_slice(), &iv, LINK_HASH_LEN as u64, head)?;
            head.copy_from_slice(&linked);
        }
        let relay_end = cursor
            .checked_add(relay.len())
            .ok_or(CryptoError::InvalidInput)?;
        encoded_relays
            .get_mut(cursor..relay_end)
            .ok_or(CryptoError::InvalidInput)?
            .copy_from_slice(&relay);
        cursor = relay_end;

        if let Some(next_key) = keys.get(index + 1) {
            let next_hash = blake3::hash(next_key.as_bytes());
            let linked_hash =
                mask_bytes_at_offset(shared.as_slice(), &iv, 0, next_hash.as_bytes())?;
            let hash_end = cursor
                .checked_add(LINK_HASH_LEN)
                .ok_or(CryptoError::InvalidInput)?;
            encoded_relays
                .get_mut(cursor..hash_end)
                .ok_or(CryptoError::InvalidInput)?
                .copy_from_slice(&linked_hash);
            cursor = hash_end;
            previous_shared = Some(shared);
        } else {
            final_shared = Some(shared);
        }
    }

    let final_shared_key = final_shared.ok_or(CryptoError::InvalidInput)?;
    Ok(ClientRelayExchange {
        iv,
        encoded_relays,
        final_shared_key,
    })
}

/// Opens and authenticates a client relay chain.
///
/// # Errors
///
/// Returns an error for an invalid key set or wire length, malformed relay,
/// failed key agreement, or failed link-hash authentication.
pub fn open_client_relays(
    keys: &[SecretRelayKey],
    xor_public: bool,
    iv: &[u8; 16],
    encoded_relays: &[u8],
) -> Result<Zeroizing<[u8; SHARED_KEY_LEN]>, CryptoError> {
    validate_key_count(keys.len())?;
    let expected_len = relay_wire_len(keys.iter().map(SecretRelayKey::relay_len))?;
    if encoded_relays.len() != expected_len {
        return Err(CryptoError::InvalidInput);
    }
    let public_keys = keys
        .iter()
        .map(SecretRelayKey::public_key)
        .collect::<Result<Vec<_>, _>>()?;
    let mut cursor = 0_usize;
    let mut previous_shared: Option<Zeroizing<[u8; SHARED_KEY_LEN]>> = None;
    let mut final_shared = None;

    for (index, (secret, public)) in keys.iter().zip(&public_keys).enumerate() {
        let relay_len = secret.relay_len();
        let relay_end = cursor
            .checked_add(relay_len)
            .ok_or(CryptoError::InvalidInput)?;
        let mut relay = encoded_relays
            .get(cursor..relay_end)
            .ok_or(CryptoError::InvalidInput)?
            .to_vec();
        cursor = relay_end;

        if let Some(previous) = previous_shared.as_ref() {
            let head = relay.get_mut(..32).ok_or(CryptoError::InvalidInput)?;
            let unlinked =
                mask_bytes_at_offset(previous.as_slice(), iv, LINK_HASH_LEN as u64, head)?;
            head.copy_from_slice(&unlinked);
        }
        if xor_public {
            relay = mask_bytes_at_offset(public.as_bytes(), iv, 0, &relay)?;
        }

        let shared = match secret {
            SecretRelayKey::X25519(private) => {
                let peer_public: &[u8; X25519_KEY_LEN] = relay
                    .as_slice()
                    .try_into()
                    .map_err(|_| CryptoError::InvalidInput)?;
                if peer_public[31] > 127 {
                    return Err(CryptoError::AuthenticationFailed);
                }
                x25519_shared_key(private, peer_public)?
            }
            SecretRelayKey::MlKem768(seed) => {
                let ciphertext: &[u8; MLKEM768_CIPHERTEXT_LEN] = relay
                    .as_slice()
                    .try_into()
                    .map_err(|_| CryptoError::InvalidInput)?;
                mlkem768_decapsulate(seed, ciphertext)?
            }
        };

        if let Some(next_public) = public_keys.get(index + 1) {
            let hash_end = cursor
                .checked_add(LINK_HASH_LEN)
                .ok_or(CryptoError::InvalidInput)?;
            let linked_hash = encoded_relays
                .get(cursor..hash_end)
                .ok_or(CryptoError::InvalidInput)?;
            cursor = hash_end;
            let recovered_hash = mask_bytes_at_offset(shared.as_slice(), iv, 0, linked_hash)?;
            let expected_hash = blake3::hash(next_public.as_bytes());
            constant_time::verify_slices_are_equal(&recovered_hash, expected_hash.as_bytes())
                .map_err(|_| CryptoError::AuthenticationFailed)?;
            previous_shared = Some(shared);
        } else {
            final_shared = Some(shared);
        }
    }

    final_shared.ok_or(CryptoError::InvalidInput)
}

fn validate_key_count(count: usize) -> Result<(), CryptoError> {
    if count == 0 || count > MAX_RELAY_KEYS {
        Err(CryptoError::InvalidInput)
    } else {
        Ok(())
    }
}

fn relay_wire_len(lengths: impl Iterator<Item = usize>) -> Result<usize, CryptoError> {
    let lengths = lengths.collect::<Vec<_>>();
    let relay_bytes = lengths
        .iter()
        .try_fold(0_usize, |sum, length| sum.checked_add(*length))
        .ok_or(CryptoError::InvalidInput)?;
    relay_bytes
        .checked_add((lengths.len() - 1) * LINK_HASH_LEN)
        .ok_or(CryptoError::InvalidInput)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::RandomError;

    struct CounterRandom(u8);

    impl CryptoRandom for CounterRandom {
        fn fill(&mut self, output: &mut [u8]) -> Result<(), RandomError> {
            for byte in output {
                *byte = self.0;
                self.0 = self.0.wrapping_add(1);
            }
            Ok(())
        }
    }

    fn key_pairs() -> (Vec<PublicRelayKey>, Vec<SecretRelayKey>) {
        let x1 = Zeroizing::new([0x11; 32]);
        let ml = Zeroizing::new([0x22; 64]);
        let x2 = Zeroizing::new([0x33; 32]);
        let public = vec![
            PublicRelayKey::X25519(x25519_public_key(&x1).unwrap()),
            PublicRelayKey::MlKem768(mlkem768_public_key_from_seed(&ml).unwrap()),
            PublicRelayKey::X25519(x25519_public_key(&x2).unwrap()),
        ];
        let secret = vec![
            SecretRelayKey::X25519(x1),
            SecretRelayKey::MlKem768(ml),
            SecretRelayKey::X25519(x2),
        ];
        (public, secret)
    }

    #[test]
    fn three_key_chain_round_trips_in_native_and_xor_public_modes() {
        let (public, secret) = key_pairs();
        for xor_public in [false, true] {
            let exchange = build_client_relays(&public, xor_public, &mut CounterRandom(1)).unwrap();
            let opened = open_client_relays(
                &secret,
                xor_public,
                exchange.iv(),
                exchange.encoded_relays(),
            )
            .unwrap();
            assert_eq!(opened.as_slice(), exchange.final_shared_key().as_slice());
        }
    }

    #[test]
    fn linked_middle_relay_mutation_fails_authentication() {
        let (public, secret) = key_pairs();
        let exchange = build_client_relays(&public, false, &mut CounterRandom(9)).unwrap();
        let mut relays = exchange.encoded_relays().to_vec();
        relays[64] ^= 1;
        assert_eq!(
            open_client_relays(&secret, false, exchange.iv(), &relays),
            Err(CryptoError::AuthenticationFailed)
        );
    }

    #[test]
    fn noncanonical_x25519_high_bit_is_rejected() {
        let private = Zeroizing::new([0x44; 32]);
        let public = [PublicRelayKey::X25519(x25519_public_key(&private).unwrap())];
        let secret = [SecretRelayKey::X25519(private)];
        let exchange = build_client_relays(&public, false, &mut CounterRandom(17)).unwrap();
        let mut relays = exchange.encoded_relays().to_vec();
        relays[31] |= 0x80;
        assert_eq!(
            open_client_relays(&secret, false, exchange.iv(), &relays),
            Err(CryptoError::AuthenticationFailed)
        );
    }

    #[test]
    fn debug_redacts_relay_material() {
        let (public, _) = key_pairs();
        let exchange = build_client_relays(&public, true, &mut CounterRandom(1)).unwrap();
        let rendered = format!("{exchange:?}");
        assert!(rendered.contains("[redacted]"));
        assert!(!rendered.contains("01020304"));
    }
}
