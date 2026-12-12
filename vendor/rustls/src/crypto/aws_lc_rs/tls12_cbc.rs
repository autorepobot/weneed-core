//! Explicit TLS1.2 ECDHE CBC/SHA1 compatibility, never a default preference.
//!
//! AES uses the pinned AWS-LC backend. CBC MAC verification uses a fixed-work
//! secret-suffix adapter over the pinned mature RustCrypto SHA1 compressor.
//! Public lengths determine every hash block, read, loop and rotation; secret
//! padding-derived lengths are used only as AAD/mask data and state selectors.

use alloc::boxed::Box;

use aws_lc_rs::{cipher, hmac, iv::FixedLength, tls_prf};
#[path = "tls12_cbc_ct.rs"]
mod ct;
use zeroize::{Zeroize, Zeroizing};

use super::tls12::{Tls12Prf, TLS12_ECDSA_SCHEMES, TLS12_RSA_SCHEMES};
use crate::crypto::cipher::{
    make_tls12_aad, AeadKey, InboundOpaqueMessage, KeyBlockShape, MessageDecrypter,
    MessageEncrypter, Tls12AeadAlgorithm, UnsupportedOperationError,
};
use crate::crypto::KeyExchangeAlgorithm;
use crate::enums::CipherSuite;
use crate::error::Error;
use crate::msgs::fragmenter::MAX_FRAGMENT_LEN;
use crate::msgs::message::{
    InboundPlainMessage, OutboundOpaqueMessage, OutboundPlainMessage, PrefixedPayload,
};
use crate::suites::{CipherSuiteCommon, ConnectionTrafficSecrets, SupportedCipherSuite};
use crate::tls12::Tls12CipherSuite;

const AES_BLOCK: usize = 16;
#[cfg(feature = "legacy-tls12")]
const TDES_BLOCK: usize = 8;
const MAC: usize = 20;
const MAX_CIPHERTEXT: usize = MAX_FRAGMENT_LEN + 2048;
pub(super) static AES128_CBC: CbcAlgorithm = CbcAlgorithm(&cipher::AES_128, 16, AES_BLOCK);
pub(super) static AES256_CBC: CbcAlgorithm = CbcAlgorithm(&cipher::AES_256, 32, AES_BLOCK);
#[cfg(feature = "legacy-tls12")]
#[allow(deprecated)] // Explicit frozen-profile compatibility; never a default or FIPS suite.
pub(super) static DES_EDE3_CBC: CbcAlgorithm = CbcAlgorithm(
    &cipher::DES_EDE3_FOR_LEGACY_USE_ONLY,
    24,
    TDES_BLOCK,
);

macro_rules! suite {
    ($name:ident, $algorithm:ident, $sign:ident) => {
        #[doc = concat!("Explicit TLS1.2 compatibility suite `", stringify!($name), "`.")]
        /// HMAC-SHA1 authenticates records; the TLS1.2 PRF and handshake hash
        /// remain SHA256. Not included in the default provider and not FIPS.
        pub static $name: SupportedCipherSuite = SupportedCipherSuite::Tls12(&Tls12CipherSuite {
            common: CipherSuiteCommon {
                suite: CipherSuite::$name,
                hash_provider: &super::hash::SHA256,
                confidentiality_limit: 1 << 24,
            },
            kx: KeyExchangeAlgorithm::ECDHE,
            sign: $sign,
            aead_alg: &$algorithm,
            prf_provider: &Tls12Prf(&tls_prf::P_SHA256),
        });
    };
}
suite!(
    TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA,
    AES128_CBC,
    TLS12_ECDSA_SCHEMES
);
suite!(
    TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA,
    AES256_CBC,
    TLS12_ECDSA_SCHEMES
);
suite!(
    TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA,
    AES128_CBC,
    TLS12_RSA_SCHEMES
);
suite!(
    TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA,
    AES256_CBC,
    TLS12_RSA_SCHEMES
);

pub(super) struct CbcAlgorithm(&'static cipher::Algorithm, usize, usize);

impl Tls12AeadAlgorithm for CbcAlgorithm {
    fn mac_key_len(&self) -> usize {
        MAC
    }

    fn key_block_shape(&self) -> KeyBlockShape {
        KeyBlockShape {
            enc_key_len: self.1,
            fixed_iv_len: 0,
            explicit_nonce_len: 0,
        }
    }

    fn encrypter(&self, _: AeadKey, _: &[u8], _: &[u8]) -> Box<dyn MessageEncrypter> {
        // The AEAD-only legacy entry cannot supply the required MAC secret.
        <dyn MessageEncrypter>::invalid()
    }

    fn decrypter(&self, _: AeadKey, _: &[u8]) -> Box<dyn MessageDecrypter> {
        <dyn MessageDecrypter>::invalid()
    }

    fn encrypter_with_mac(
        &self,
        key: AeadKey,
        iv: &[u8],
        extra: &[u8],
        mac_key: &[u8],
    ) -> Box<dyn MessageEncrypter> {
        if mac_key.len() != MAC || !iv.is_empty() || !extra.is_empty() {
            return <dyn MessageEncrypter>::invalid();
        }
        let Ok(key) = cipher::UnboundCipherKey::new(self.0, key.as_ref()) else {
            return <dyn MessageEncrypter>::invalid();
        };
        let Ok(key) = cipher::EncryptingKey::cbc(key) else {
            return <dyn MessageEncrypter>::invalid();
        };
        Box::new(CbcEncrypter {
            key,
            mac: hmac::Key::new(hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY, mac_key),
            block: self.2,
        })
    }

    fn decrypter_with_mac(
        &self,
        key: AeadKey,
        iv: &[u8],
        mac_key: &[u8],
    ) -> Box<dyn MessageDecrypter> {
        if mac_key.len() != MAC || !iv.is_empty() {
            return <dyn MessageDecrypter>::invalid();
        }
        let Ok(key) = cipher::UnboundCipherKey::new(self.0, key.as_ref()) else {
            return <dyn MessageDecrypter>::invalid();
        };
        let Ok(key) = cipher::DecryptingKey::cbc(key) else {
            return <dyn MessageDecrypter>::invalid();
        };
        Box::new(CbcDecrypter {
            key,
            mac: ct::Key::new(mac_key),
            block: self.2,
        })
    }

    fn extract_keys(
        &self,
        _: AeadKey,
        _: &[u8],
        _: &[u8],
    ) -> Result<ConnectionTrafficSecrets, UnsupportedOperationError> {
        // No unreviewed CBC kTLS/secret-extraction representation is invented.
        Err(UnsupportedOperationError)
    }
}

struct CbcEncrypter {
    key: cipher::EncryptingKey,
    mac: hmac::Key,
    block: usize,
}

fn mac(key: &hmac::Key, header: &[u8], content: &[u8]) -> hmac::Tag {
    let mut context = hmac::Context::with_key(key);
    context.update(header);
    context.update(content);
    context.sign()
}

impl MessageEncrypter for CbcEncrypter {
    fn encrypt(
        &mut self,
        msg: OutboundPlainMessage<'_>,
        seq: u64,
    ) -> Result<OutboundOpaqueMessage, Error> {
        let len = msg.payload.len();
        if len > MAX_FRAGMENT_LEN {
            return Err(Error::EncryptError);
        }
        let mut payload = PrefixedPayload::with_capacity(self.encrypted_payload_len(len));
        payload.extend_from_slice(&[0u8; 16][..self.block]);
        payload.extend_from_chunks(&msg.payload);
        let tag = mac(
            &self.mac,
            &make_tls12_aad(seq, msg.typ, msg.version, len),
            &payload.as_mut()[self.block..],
        );
        payload.extend_from_slice(tag.as_ref());
        let padding_bytes = self.block - ((len + MAC) % self.block);
        let padding_byte = u8::try_from(padding_bytes - 1).map_err(|_| Error::EncryptError)?;
        payload.extend_from_slice(&[padding_byte; 16][..padding_bytes]);
        // AWS-LC generates a fresh unpredictable IV of the algorithm's block size.
        let Ok(context) = self.key.encrypt(&mut payload.as_mut()[self.block..]) else {
            payload.as_mut().zeroize();
            return Err(Error::EncryptError);
        };
        let iv: &[u8] = (&context).try_into().map_err(|_| Error::EncryptError)?;
        payload.as_mut()[..self.block].copy_from_slice(iv);
        Ok(OutboundOpaqueMessage::new(msg.typ, msg.version, payload))
    }

    fn encrypted_payload_len(&self, len: usize) -> usize {
        let body = len.saturating_add(MAC);
        self.block
            .saturating_add(body)
            .saturating_add(self.block - body % self.block)
    }
}

struct CbcDecrypter {
    key: cipher::DecryptingKey,
    mac: ct::Key,
    block: usize,
}

impl MessageDecrypter for CbcDecrypter {
    fn decrypt<'a>(
        &mut self,
        mut msg: InboundOpaqueMessage<'a>,
        seq: u64,
    ) -> Result<InboundPlainMessage<'a>, Error> {
        let len = msg.payload.len();
        // Public framing only. AES needs a 32-byte minimum body; 3DES needs 24.
        let minimum_body = MAC + self.block - MAC % self.block;
        if !(self.block + minimum_body..=MAX_CIPHERTEXT).contains(&len)
            || (len - self.block) % self.block != 0
        {
            return Err(Error::DecryptError);
        }
        let context = match self.block {
            AES_BLOCK => {
                let iv: [u8; AES_BLOCK] = msg.payload[..AES_BLOCK].try_into().unwrap();
                cipher::DecryptionContext::Iv128(FixedLength::from(iv))
            }
            #[cfg(feature = "legacy-tls12")]
            TDES_BLOCK => {
                let iv: [u8; TDES_BLOCK] = msg.payload[..TDES_BLOCK].try_into().unwrap();
                cipher::DecryptionContext::Iv64(FixedLength::from(iv))
            }
            _ => return Err(Error::DecryptError),
        };
        if self
            .key
            .decrypt(&mut msg.payload[self.block..], context)
            .is_err()
        {
            msg.payload.zeroize();
            return Err(Error::DecryptError);
        }

        let body = &msg.payload[self.block..];
        // This secret length is AAD/mask data only inside the fixed-work
        // adapter. No payload slice or hash schedule uses it as a bound.
        let mut plain_len = u16::try_from(body.len())
            .map_err(|_| Error::DecryptError)?
            .wrapping_sub(21)
            .wrapping_sub(u16::from(body[body.len() - 1]));
        let header = Zeroizing::new(make_tls12_aad(
            seq,
            msg.typ,
            msg.version,
            usize::from(plain_len),
        ));
        // The negotiated cipher block size is public and fixed per connection.
        // Keep the original scalar verifier for 3DES; only AES uses packed lanes.
        let authenticated = if self.block == AES_BLOCK {
            self.mac.verify_aes(&header, body, plain_len)
        } else {
            self.mac.verify(&header, body, plain_len)
        };
        if authenticated.unwrap_u8() != 1 {
            plain_len.zeroize();
            msg.payload.zeroize();
            return Err(Error::DecryptError);
        }
        let plain_len = usize::from(plain_len);
        if plain_len > MAX_FRAGMENT_LEN {
            msg.payload.zeroize();
            return Err(Error::PeerSentOversizedRecord);
        }
        Ok(msg.into_plain_message_range(self.block..self.block + plain_len))
    }
}
