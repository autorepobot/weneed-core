// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! TLS1.2 GCM authenticated-range and error-state regression tests.
//! Keys, nonces and messages are public synthetic fixture values.
use rustls::crypto::aws_lc_rs::cipher_suite;
use rustls::crypto::cipher::{AeadKey, InboundOpaqueMessage, OutboundChunks, OutboundPlainMessage};
use rustls::{ContentType, Error, ProtocolVersion, SupportedCipherSuite, Tls12CipherSuite};

fn key(bits: usize) -> AeadKey {
    if bits == 128 {
        AeadKey::from_128_bit([0x53; 16])
    } else {
        AeadKey::from([0x53; 32])
    }
}

fn suites() -> [(SupportedCipherSuite, usize); 6] {
    [
        (cipher_suite::TLS_RSA_WITH_AES_128_GCM_SHA256, 128),
        (cipher_suite::TLS_RSA_WITH_AES_256_GCM_SHA384, 256),
        (cipher_suite::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256, 128),
        (cipher_suite::TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384, 256),
        (cipher_suite::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256, 128),
        (cipher_suite::TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384, 256),
    ]
}

fn fixture(suite: &'static Tls12CipherSuite, bits: usize, plain: &[u8]) -> Vec<u8> {
    let mut sender = suite.aead_alg.encrypter(key(bits), &[0x17; 4], &[0x39; 8]);
    sender
        .encrypt(
            OutboundPlainMessage {
                typ: ContentType::ApplicationData,
                version: ProtocolVersion::TLSv1_2,
                payload: OutboundChunks::Single(plain),
            },
            42,
        )
        .unwrap()
        .payload
        .as_ref()
        .to_vec()
}

#[test]
fn gcm_shared_suites_preserve_authenticated_ranges_and_public_short_rejection() {
    for (supported, bits) in suites() {
        let SupportedCipherSuite::Tls12(suite) = supported else {
            panic!("TLS1.2 fixture")
        };
        let mut receiver = suite.aead_alg.decrypter(key(bits), &[0x17; 4]);
        for len in [0, 1, 15, 16, 17, 63, 64, 65, 1023, 1024, 1025, 16383, 16384, 16385] {
            let plain = vec![0x3c; len];
            let mut wire = fixture(suite, bits, &plain);
            let result = receiver.decrypt(
                InboundOpaqueMessage::new(ContentType::ApplicationData, ProtocolVersion::TLSv1_2, &mut wire),
                42,
            );
            if len > 16384 {
                assert!(matches!(result, Err(Error::PeerSentOversizedRecord)));
            } else {
                assert_eq!(result.unwrap().payload, plain);
            }
        }
        for len in 0..24 {
            let mut wire = vec![0x67; len];
            let before = wire.clone();
            assert!(matches!(
                receiver.decrypt(
                    InboundOpaqueMessage::new(ContentType::ApplicationData, ProtocolVersion::TLSv1_2, &mut wire),
                    42,
                ),
                Err(Error::DecryptError)
            ));
            assert_eq!(wire, before);
        }
    }
}

#[test]
fn gcm_rejects_nonce_tag_ciphertext_and_aad_tampering_without_plaintext_delivery() {
    for (supported, bits) in suites() {
        let SupportedCipherSuite::Tls12(suite) = supported else {
            panic!("TLS1.2 fixture")
        };
        let mut receiver = suite.aead_alg.decrypter(key(bits), &[0x17; 4]);
        for len in [0, 1, 16, 64, 1024, 16384] {
            let good = fixture(suite, bits, &vec![0x3c; len]);
            for fault in 0..6 {
                let mut wire = good.clone();
                let mut typ = ContentType::ApplicationData;
                let mut version = ProtocolVersion::TLSv1_2;
                let mut seq = 42;
                match fault {
                    0 => wire[0] ^= 1,
                    1 => wire[8 + len / 2] ^= 1,
                    2 => *wire.last_mut().unwrap() ^= 1,
                    3 => seq ^= 1,
                    4 => typ = ContentType::Handshake,
                    _ => version = ProtocolVersion::TLSv1_1,
                }
                let before = wire.clone();
                assert!(matches!(
                    receiver.decrypt(InboundOpaqueMessage::new(typ, version, &mut wire), seq),
                    Err(Error::DecryptError)
                ));
                assert_eq!(&wire[..8], &before[..8]);
                assert!(wire[8..8 + len].iter().all(|byte| *byte == 0));
                assert_eq!(&wire[8 + len..], &before[8 + len..]);
            }
        }
    }
}
