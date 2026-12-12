// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! C2 non-FIPS send integration controls with public synthetic test material.
//! Logged runs may set `WENEED_C2_TEST_DOMAIN`; ordinary tests use deterministic fixtures.
use aws_lc_rs::aead;
use rustls::crypto::aws_lc_rs::cipher_suite;
use rustls::crypto::cipher::{AeadKey, OutboundChunks, OutboundPlainMessage};
use rustls::{ContentType, Error, ProtocolVersion, SupportedCipherSuite};

fn public_key(test: u8, group: u16, case: u16) -> [u8; 32] {
    let domain = std::env::var("WENEED_C2_TEST_DOMAIN")
        .map_or(0, |v| v.parse::<u32>().expect("numeric test domain"));
    let mut key = [0_u8; 32];
    key[..3].copy_from_slice(&[0xc9, 0x69, test]);
    key[3..7].copy_from_slice(&domain.to_be_bytes());
    key[7..9].copy_from_slice(&group.to_be_bytes());
    key[9..11].copy_from_slice(&case.to_be_bytes());
    key[11..16].copy_from_slice(&[0x31, 0x43, 0x32, 0x01, 0x27]);
    for i in 0..16 {
        key[16 + i] = key[i] ^ 0xa5;
    }
    key
}

fn algorithm(bits: usize) -> &'static aead::Algorithm {
    if bits == 128 {
        &aead::AES_128_GCM
    } else {
        &aead::AES_256_GCM
    }
}
fn rustls_key(raw: [u8; 32], bits: usize) -> AeadKey {
    if bits == 128 {
        AeadKey::from_128_bit(raw[..16].try_into().unwrap())
    } else {
        AeadKey::from(raw)
    }
}
fn nonce(sequence: u64) -> [u8; 12] {
    let mut value = [0_u8; 12];
    value[4..].copy_from_slice(&sequence.to_be_bytes());
    value
}
fn aad(sequence: u64, length: usize) -> [u8; 13] {
    let mut value = [0_u8; 13];
    value[..8].copy_from_slice(&sequence.to_be_bytes());
    value[8..11].copy_from_slice(&[23, 3, 3]);
    value[11..].copy_from_slice(&u16::try_from(length).unwrap().to_be_bytes());
    value
}
fn authentication(protocol: aead::TlsProtocolId, sequence: u64, length: usize) -> Vec<u8> {
    if protocol == aead::TlsProtocolId::TLS12 {
        aad(sequence, length).to_vec()
    } else {
        let size = u16::try_from(length + 16).unwrap().to_be_bytes();
        vec![23, 3, 3, size[0], size[1]]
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

#[test]
fn six_gcm_suites_send_single_multiple_and_fragment_ranges_to_original_opener() {
    for (index, (supported, bits)) in suites().into_iter().enumerate() {
        let SupportedCipherSuite::Tls12(suite) = supported else {
            panic!("TLS1.2 fixture")
        };
        let raw = public_key(1, u16::try_from(index).unwrap(), 0);
        let mut sender = suite
            .aead_alg
            .encrypter(rustls_key(raw, bits), &[0; 4], &[0; 8]);
        let opener = aead::LessSafeKey::new(
            aead::UnboundKey::new(algorithm(bits), &raw[..bits / 8]).unwrap(),
        );
        // Fresh TLS keys learn the XOR mask from the sequence-zero nonce.
        let mut sequence = 0_u64;
        for length in [0, 1, 15, 16, 17, 63, 64, 65, 95, 96, 97, 1024, 16384] {
            let plain: Vec<u8> = (0..length)
                .map(|i| u8::try_from(i % 251).unwrap())
                .collect();
            let split = length / 2;
            let chunks = [&plain[..split], &[], &plain[split..]];
            let prefix = [0x77; 2];
            let suffix = [0x88; 3];
            let guarded = [
                &prefix[..],
                &plain[..split],
                &[],
                &plain[split..],
                &suffix[..],
            ];
            for form in 0..3 {
                let payload = match form {
                    0 => OutboundChunks::Single(&plain),
                    1 => OutboundChunks::new(&chunks),
                    _ => OutboundChunks::Multiple {
                        chunks: &guarded,
                        start: 2,
                        end: 2 + length,
                    },
                };
                let wire = sender
                    .encrypt(
                        OutboundPlainMessage {
                            typ: ContentType::ApplicationData,
                            version: ProtocolVersion::TLSv1_2,
                            payload,
                        },
                        sequence,
                    )
                    .unwrap();
                assert_eq!(wire.payload.as_ref().len(), length + 24);
                assert_eq!(&wire.payload.as_ref()[..8], sequence.to_be_bytes());
                let mut sealed = wire.payload.as_ref()[8..].to_vec();
                let recovered = opener
                    .open_in_place(
                        aead::Nonce::assume_unique_for_key(nonce(sequence)),
                        aead::Aad::from(aad(sequence, length)),
                        &mut sealed,
                    )
                    .unwrap();
                assert_eq!(recovered, plain);
                sequence += 1;
            }
        }
    }
}

#[test]
fn all_gcm_send_algorithms_preserve_duplicate_nonce_rejection() {
    for (index, (supported, bits)) in suites().into_iter().enumerate() {
        let SupportedCipherSuite::Tls12(suite) = supported else {
            panic!("TLS1.2 fixture")
        };
        let raw = public_key(2, u16::try_from(index).unwrap(), 0);
        let mut sender = suite
            .aead_alg
            .encrypter(rustls_key(raw, bits), &[0; 4], &[0; 8]);
        let message = || OutboundPlainMessage {
            typ: ContentType::ApplicationData,
            version: ProtocolVersion::TLSv1_2,
            payload: OutboundChunks::Single(&[0x42; 64]),
        };
        assert!(sender.encrypt(message(), 0).is_ok());
        assert!(matches!(
            sender.encrypt(message(), 0),
            Err(Error::EncryptError)
        ));
        assert!(sender.encrypt(message(), 1).is_ok());
    }
}

#[test]
fn additive_scatter_api_opens_both_tls_protocols_and_extra_plaintext() {
    for (protocol_index, protocol) in [aead::TlsProtocolId::TLS12, aead::TlsProtocolId::TLS13]
        .into_iter()
        .enumerate()
    {
        for (key_index, bits) in [128, 256].into_iter().enumerate() {
            let group = u16::try_from(protocol_index * 2 + key_index).unwrap();
            let raw = public_key(3, group, 0);
            let mut sender =
                aead::TlsRecordSealingKey::new(algorithm(bits), protocol, &raw[..bits / 8])
                    .unwrap();
            let opener = aead::LessSafeKey::new(
                aead::UnboundKey::new(algorithm(bits), &raw[..bits / 8]).unwrap(),
            );
            // Fresh TLS keys learn the XOR mask from the sequence-zero nonce.
            let mut sequence = 0_u64;
            for length in [0, 1, 16, 64] {
                for extra_length in [0, 1, 19] {
                    let mut input = vec![0x39; length];
                    let extra = vec![0x73; extra_length];
                    let mut expected = input.clone();
                    expected.extend_from_slice(&extra);
                    let mut extra_out = vec![0; extra_length + 16];
                    let authentication = authentication(protocol, sequence, length + extra_length);
                    sender
                        .seal_in_place_scatter(
                            aead::Nonce::assume_unique_for_key(nonce(sequence)),
                            aead::Aad::from(authentication.as_slice()),
                            &mut input,
                            &extra,
                            &mut extra_out,
                        )
                        .unwrap();
                    input.extend_from_slice(&extra_out);
                    let recovered = opener
                        .open_in_place(
                            aead::Nonce::assume_unique_for_key(nonce(sequence)),
                            aead::Aad::from(authentication.as_slice()),
                            &mut input,
                        )
                        .unwrap();
                    assert_eq!(recovered, expected);
                    sequence += 1;
                }
            }
        }
    }
}

#[test]
fn additive_scatter_api_rejects_invalid_output_lengths_and_nonce_reuse() {
    for (protocol_index, protocol) in [aead::TlsProtocolId::TLS12, aead::TlsProtocolId::TLS13]
        .into_iter()
        .enumerate()
    {
        for (key_index, bits) in [128, 256].into_iter().enumerate() {
            let group = u16::try_from(protocol_index * 2 + key_index).unwrap();
            for (case, bad_length) in [0, 4, 15, 17, 20].into_iter().enumerate() {
                let raw = public_key(4, group, u16::try_from(case).unwrap());
                let mut sender =
                    aead::TlsRecordSealingKey::new(algorithm(bits), protocol, &raw[..bits / 8])
                        .unwrap();
                assert!(
                    sender
                        .seal_in_place_scatter(
                            aead::Nonce::assume_unique_for_key(nonce(0)),
                            aead::Aad::from(authentication(protocol, 0, 12)),
                            &mut [0x41; 9],
                            &[0x42; 3],
                            &mut vec![0; bad_length]
                        )
                        .is_err()
                );
            }
            let raw = public_key(4, group, 99);
            let mut sender =
                aead::TlsRecordSealingKey::new(algorithm(bits), protocol, &raw[..bits / 8])
                    .unwrap();
            assert!(
                sender
                    .seal_in_place_scatter(
                        aead::Nonce::assume_unique_for_key(nonce(0)),
                        aead::Aad::from(authentication(protocol, 0, 12)),
                        &mut [0x41; 9],
                        &[0x42; 3],
                        &mut [0; 19]
                    )
                    .is_ok()
            );
            assert!(
                sender
                    .seal_in_place_scatter(
                        aead::Nonce::assume_unique_for_key(nonce(0)),
                        aead::Aad::from(authentication(protocol, 0, 12)),
                        &mut [0x41; 9],
                        &[0x42; 3],
                        &mut [0; 19]
                    )
                    .is_err()
            );
        }
    }
}

#[test]
fn original_and_scatter_paths_reject_rollback_relative_to_the_first_nonce_mask() {
    // With first nonce 1, the backend mask is 1; raw nonces 1,2,3 decode to
    // counters 0,3,2. Both original and additive APIs must reject the rollback.
    for (key_index, bits) in [128, 256].into_iter().enumerate() {
        for route in 0..2 {
            let raw = public_key(5, u16::try_from(key_index * 2 + route).unwrap(), 0);
            let mut sender = aead::TlsRecordSealingKey::new(
                algorithm(bits),
                aead::TlsProtocolId::TLS13,
                &raw[..bits / 8],
            )
            .unwrap();
            for (index, raw_nonce) in [1_u64, 2, 3].into_iter().enumerate() {
                let mut input = [];
                let authentication = authentication(aead::TlsProtocolId::TLS13, raw_nonce, 0);
                let result = if route == 0 {
                    sender
                        .seal_in_place_separate_tag(
                            aead::Nonce::assume_unique_for_key(nonce(raw_nonce)),
                            aead::Aad::from(authentication),
                            &mut input,
                        )
                        .map(|_| ())
                } else {
                    sender.seal_in_place_scatter(
                        aead::Nonce::assume_unique_for_key(nonce(raw_nonce)),
                        aead::Aad::from(authentication),
                        &mut input,
                        &[],
                        &mut [0; 16],
                    )
                };
                assert_eq!(result.is_ok(), index < 2);
            }
        }
    }
}
