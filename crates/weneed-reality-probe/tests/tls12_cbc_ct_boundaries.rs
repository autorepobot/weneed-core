// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Independent AWS-LC HMAC/AES oracle for the secret-suffix adapter boundaries.
//! All lengths, keys, IVs and data are public synthetic test parameters.
use aws_lc_rs::{cipher, hmac, iv::FixedLength};
use rustls::crypto::aws_lc_rs::cipher_suite;
use rustls::crypto::cipher::{AeadKey, InboundOpaqueMessage};
use rustls::{ContentType, Error, ProtocolVersion, SupportedCipherSuite};

const SEQUENCE: u64 = 0x1234_5678_9abc_def0;
const PADDING: [usize; 26] = [
    0, 1, 8, 9, 16, 17, 24, 25, 32, 33, 40, 41, 48, 49, 56, 57, 63, 64, 127, 128, 191,
    192, 223, 224, 254, 255,
];

#[derive(Clone, Copy, PartialEq, Eq)]
enum Fault {
    Good,
    Mac,
    Padding,
    AadLength,
    Sequence,
}

fn reference_record(bits: usize, body_len: usize, padding: usize, fault: Fault) -> (Vec<u8>, Option<Vec<u8>>) {
    let mut expected = None;
    let mut body = if let Some(n) = body_len.checked_sub(21 + padding) {
        let plain: Vec<u8> = (0..n)
            .map(|i| u8::try_from((i * 17 + padding + 39) % 251).unwrap())
            .collect();
        let mut aad = [0u8; 13];
        let sequence = if fault == Fault::Sequence { SEQUENCE ^ 1 } else { SEQUENCE };
        aad[..8].copy_from_slice(&sequence.to_be_bytes());
        aad[8] = 23;
        aad[9..11].copy_from_slice(&[3, 3]);
        let n = n + usize::from(fault == Fault::AadLength);
        aad[11..].copy_from_slice(&u16::try_from(n).unwrap().to_be_bytes());
        let key = hmac::Key::new(hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY, &[0xa7; 20]);
        let mut oracle = hmac::Context::with_key(&key);
        oracle.update(&aad);
        oracle.update(&plain);
        let mut tag = oracle.sign().as_ref().to_vec();
        if fault == Fault::Mac { tag[11] ^= 0x80; }
        let mut body = plain.clone();
        body.extend_from_slice(&tag);
        body.extend(std::iter::repeat_n(u8::try_from(padding).unwrap(), padding + 1));
        if fault == Fault::Padding { body[plain.len() + 20] ^= 1; }
        if fault == Fault::Good { expected = Some(plain); }
        body
    } else {
        let mut body: Vec<u8> = (0..body_len)
            .map(|i| u8::try_from((i * 31 + 11) % 251).unwrap())
            .collect();
        body[body_len - 1] = u8::try_from(padding).unwrap();
        body
    };
    assert_eq!(body.len(), body_len);
    let algorithm = if bits == 128 { &cipher::AES_128 } else { &cipher::AES_256 };
    let material = vec![0x31; bits / 8];
    let key = cipher::EncryptingKey::cbc(cipher::UnboundCipherKey::new(algorithm, &material).unwrap()).unwrap();
    let iv = [0x52; 16];
    key.less_safe_encrypt(&mut body, cipher::EncryptionContext::Iv128(FixedLength::from(iv))).unwrap();
    let mut ciphertext = iv.to_vec();
    ciphertext.extend_from_slice(&body);
    (ciphertext, expected)
}

fn check(bits: usize, body_len: usize, padding: usize, fault: Fault) {
    let (mut ciphertext, expected) = reference_record(bits, body_len, padding, fault);
    let (suite, key) = if bits == 128 {
        (cipher_suite::TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA, AeadKey::from_128_bit([0x31; 16]))
    } else {
        (cipher_suite::TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA, AeadKey::from([0x31; 32]))
    };
    let SupportedCipherSuite::Tls12(suite) = suite else { panic!("TLS1.2 required") };
    let mut decrypter = suite.aead_alg.decrypter_with_mac(key, &[], &[0xa7; 20]);
    let result = decrypter.decrypt(
        InboundOpaqueMessage::new(ContentType::ApplicationData, ProtocolVersion::TLSv1_2, &mut ciphertext),
        SEQUENCE,
    );
    match expected {
        Some(plain) if plain.len() <= 16_384 => assert_eq!(result.unwrap().payload, plain),
        Some(_) => {
            assert!(matches!(result, Err(Error::PeerSentOversizedRecord)));
            assert!(ciphertext.iter().all(|byte| *byte == 0));
        }
        None => {
            assert!(matches!(result, Err(Error::DecryptError)));
            assert!(ciphertext.iter().all(|byte| *byte == 0));
        }
    }
}

#[test]
fn sha1_padding_prefix_and_secret_suffix_boundaries_keep_independent_mac_semantics() {
    let mut records = 0;
    for bits in [128, 256] {
        for body_len in [32, 48, 272, 288, 304, 320, 336, 352, 368, 384, 400, 416, 432, 448, 512, 528, 1040, 1072] {
            for padding in 0..=255 {
                check(bits, body_len, padding, Fault::Good);
                records += 1;
                if body_len >= 21 + padding && PADDING.contains(&padding) {
                    for fault in [Fault::Mac, Fault::Padding, Fault::AadLength, Fault::Sequence] {
                        check(bits, body_len, padding, fault);
                        records += 1;
                    }
                }
            }
        }
        for body_len in [16_384, 16_400, 16_416, 16_432, 18_416] {
            for padding in PADDING {
                for fault in [Fault::Good, Fault::Mac, Fault::Padding, Fault::AadLength, Fault::Sequence] {
                    check(bits, body_len, padding, fault);
                    records += 1;
                }
            }
        }
    }
    assert_eq!(records, 13_924);
}
