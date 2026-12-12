// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Independent Go EDE3-CBC vectors and public/secret failure boundaries.
use rustls::crypto::aws_lc_rs::cipher_suite;
use rustls::crypto::cipher::{AeadKey, InboundOpaqueMessage};
use rustls::{ContentType, Error, ProtocolVersion, SupportedCipherSuite};

const SEQUENCE: u64 = 0x1234_5678_9abc_def0;

fn decode_hex(value: &str) -> Vec<u8> {
    assert_eq!(value.len() % 2, 0);
    value
        .as_bytes()
        .as_chunks::<2>()
        .0
        .iter()
        .map(|pair| {
            let text = std::str::from_utf8(pair).unwrap();
            u8::from_str_radix(text, 16).unwrap()
        })
        .collect()
}

struct Vector {
    id: String,
    key: Vec<u8>,
    mac: Vec<u8>,
    iv: Vec<u8>,
    sequence: u64,
    typ: u8,
    expect: String,
    plaintext: Vec<u8>,
    ciphertext: Vec<u8>,
}

fn vectors() -> Vec<Vector> {
    include_str!("fixtures/tls12_tdes_vectors.tsv")
        .lines()
        .filter(|line| !line.is_empty() && !line.starts_with('#') && !line.starts_with("id\t"))
        .map(|line| {
            let fields: Vec<_> = line.split('\t').collect();
            assert_eq!(fields.len(), 10, "bad vector row: {line}");
            Vector {
                id: fields[0].to_owned(),
                key: decode_hex(fields[1]),
                mac: decode_hex(fields[2]),
                iv: decode_hex(fields[3]),
                sequence: u64::from_str_radix(fields[4], 16).unwrap(),
                typ: u8::from_str_radix(fields[5], 16).unwrap(),
                expect: fields[7].to_owned(),
                plaintext: decode_hex(fields[8]),
                ciphertext: decode_hex(fields[9]),
            }
        })
        .collect()
}

fn suites() -> [SupportedCipherSuite; 2] {
    [
        cipher_suite::TLS_ECDHE_RSA_WITH_3DES_EDE_CBC_SHA,
        cipher_suite::TLS_RSA_WITH_3DES_EDE_CBC_SHA,
    ]
}

fn decrypt(
    supported: SupportedCipherSuite,
    vector: &Vector,
    wire: &mut [u8],
    sequence: u64,
    typ: ContentType,
    version: ProtocolVersion,
) -> Result<Vec<u8>, Error> {
    let SupportedCipherSuite::Tls12(suite) = supported else {
        panic!("3DES is TLS1.2 only")
    };
    let mut decrypter = suite.aead_alg.decrypter_with_mac(
        AeadKey::from_192_bit(vector.key.clone().try_into().unwrap()),
        &[],
        &vector.mac,
    );
    decrypter
        .decrypt(
            InboundOpaqueMessage::new(typ, version, wire),
            sequence,
        )
        .map(|message| message.payload.to_vec())
}

#[test]
fn go_ede3_vectors_cover_real_eight_byte_records_and_failures() {
    let mut rows = 0usize;
    let mut ok = 0usize;
    let mut oversize = 0usize;
    let mut bad = 0usize;
    for vector in vectors() {
        assert_eq!(vector.key.len(), 24, "{}", vector.id);
        assert_eq!(vector.mac.len(), 20, "{}", vector.id);
        assert_eq!(vector.iv.len(), 8, "{}", vector.id);
        assert!(vector.ciphertext.starts_with(&vector.iv), "{}", vector.id);
        assert_eq!(vector.ciphertext.len() % 8, 0, "{}", vector.id);
        for suite in suites() {
            let mut wire = vector.ciphertext.clone();
            let result = decrypt(
                suite,
                &vector,
                &mut wire,
                vector.sequence,
                ContentType::from(vector.typ),
                ProtocolVersion::TLSv1_2,
            );
            match vector.expect.as_str() {
                "ok" => {
                    assert_eq!(result.unwrap(), vector.plaintext, "{}", vector.id);
                }
                "oversize" => {
                    assert!(matches!(result, Err(Error::PeerSentOversizedRecord)), "{}", vector.id);
                    assert!(wire.iter().all(|byte| *byte == 0), "{}", vector.id);
                }
                "bad_mac" | "bad_padding" | "bad_aad" => {
                    assert!(matches!(result, Err(Error::DecryptError)), "{}", vector.id);
                    assert!(wire.iter().all(|byte| *byte == 0), "{}", vector.id);
                }
                other => panic!("unexpected oracle status {other}"),
            }
            rows += 1;
            match vector.expect.as_str() {
                "ok" => ok += 1,
                "oversize" => oversize += 1,
                _ => bad += 1,
            }
        }
    }
    assert_eq!((rows, ok, oversize, bad), (596, 532, 4, 60));
}

#[test]
fn iv_ciphertext_sequence_type_and_version_are_all_authenticated() {
    let vector = vectors()
        .into_iter()
        .find(|vector| vector.id == "padding-005")
        .unwrap();
    for suite in suites() {
        for fault in 0..5 {
            let mut wire = vector.ciphertext.clone();
            let mut sequence = vector.sequence;
            let mut typ = ContentType::ApplicationData;
            let mut version = ProtocolVersion::TLSv1_2;
            match fault {
                0 => wire[0] ^= 1,
                1 => {
                    let last = wire.len() - 1;
                    wire[last] ^= 1;
                }
                2 => sequence ^= 1,
                3 => typ = ContentType::Handshake,
                4 => version = ProtocolVersion::Unknown(0x0304),
                _ => unreachable!(),
            }
            assert!(matches!(
                decrypt(suite, &vector, &mut wire, sequence, typ, version),
                Err(Error::DecryptError)
            ));
            assert!(wire.iter().all(|byte| *byte == 0), "fault={fault}");
        }
    }
}

#[test]
fn public_framing_rejection_is_distinct_from_post_decrypt_zeroization() {
    let vector = vectors()
        .into_iter()
        .find(|vector| vector.id == "padding-005")
        .unwrap();
    let SupportedCipherSuite::Tls12(suite) = suites()[0] else {
        panic!("3DES is TLS1.2 only")
    };
    for len in [0usize, 1, 7, 8, 23, 31, 33, 18_433, 18_440] {
        let mut wire = vec![0x5a; len];
        let mut decrypter = suite.aead_alg.decrypter_with_mac(
            AeadKey::from_192_bit(vector.key.clone().try_into().unwrap()),
            &[],
            &vector.mac,
        );
        let result = decrypter.decrypt(
            InboundOpaqueMessage::new(
                ContentType::ApplicationData,
                ProtocolVersion::TLSv1_2,
                &mut wire,
            ),
            SEQUENCE,
        );
        assert!(matches!(result, Err(Error::DecryptError)), "len={len}");
        assert!(wire.iter().all(|byte| *byte == 0x5a), "len={len}");
    }

    let mut wire = vec![0u8; 32];
    let mut decrypter = suite.aead_alg.decrypter_with_mac(
        AeadKey::from_192_bit(vector.key.clone().try_into().unwrap()),
        &[],
        &vector.mac,
    );
    assert!(matches!(
        decrypter.decrypt(
            InboundOpaqueMessage::new(
                ContentType::ApplicationData,
                ProtocolVersion::TLSv1_2,
                &mut wire,
            ),
            SEQUENCE,
        ),
        Err(Error::DecryptError)
    ));
    assert!(wire.iter().all(|byte| *byte == 0));
}

#[test]
fn suite_shapes_and_tdes_record_close_limit_are_explicit() {
    for supported in suites() {
        let SupportedCipherSuite::Tls12(suite) = supported else {
            panic!("3DES is TLS1.2 only")
        };
        let shape = suite.aead_alg.key_block_shape();
        assert_eq!(shape.enc_key_len, 24);
        assert_eq!(shape.fixed_iv_len, 0);
        assert_eq!(shape.explicit_nonce_len, 0);
        assert_eq!(suite.aead_alg.mac_key_len(), 20);
        assert_eq!(suite.common.confidentiality_limit, 510);
        assert!((suite.common.confidentiality_limit + 1) * 2051 < (1 << 20));
        assert!(!suite.fips());
    }

    for (supported, key_len, mac_len, fixed, explicit) in [
        (cipher_suite::TLS_RSA_WITH_AES_128_GCM_SHA256, 16, 0, 4, 8),
        (cipher_suite::TLS_RSA_WITH_AES_256_GCM_SHA384, 32, 0, 4, 8),
        (cipher_suite::TLS_RSA_WITH_AES_128_CBC_SHA, 16, 20, 0, 0),
        (cipher_suite::TLS_RSA_WITH_AES_256_CBC_SHA, 32, 20, 0, 0),
    ] {
        let SupportedCipherSuite::Tls12(suite) = supported else {
            panic!("legacy suite is TLS1.2 only")
        };
        let shape = suite.aead_alg.key_block_shape();
        assert_eq!(shape.enc_key_len, key_len);
        assert_eq!(suite.aead_alg.mac_key_len(), mac_len);
        assert_eq!(shape.fixed_iv_len, fixed);
        assert_eq!(shape.explicit_nonce_len, explicit);
    }
}
