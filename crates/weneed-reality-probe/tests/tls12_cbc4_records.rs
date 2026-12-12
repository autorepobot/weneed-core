// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Public-API record tests. All key bytes and independent vectors are public
//! synthetic constants. No networking APIs or workspace private keys are used.
use ::aws_lc_rs::digest;
use rustls::crypto::aws_lc_rs::{self, cipher_suite};
use rustls::crypto::cipher::{AeadKey, InboundOpaqueMessage, OutboundChunks, OutboundPlainMessage};
use rustls::{ContentType, Error, ProtocolVersion, SupportedCipherSuite, Tls12CipherSuite};
use std::fmt::Write as _;

fn suite(bits: usize) -> &'static Tls12CipherSuite {
    let SupportedCipherSuite::Tls12(suite) = (if bits == 128 {
        cipher_suite::TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA
    } else {
        cipher_suite::TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA
    }) else {
        panic!("TLS1.2 suite required")
    };
    suite
}
fn key(bits: usize) -> AeadKey {
    if bits == 128 {
        AeadKey::from_128_bit(std::array::from_fn(|i| 0x10 + u8::try_from(i).unwrap()))
    } else {
        AeadKey::from(std::array::from_fn(|i| 0x10 + u8::try_from(i).unwrap()))
    }
}
fn mac_key() -> [u8; 20] {
    std::array::from_fn(|i| 0xa0 + u8::try_from(i).unwrap())
}
fn hash(data: &[u8]) -> String {
    let mut encoded = String::with_capacity(64);
    for byte in digest::digest(&digest::SHA256, data).as_ref() {
        write!(encoded, "{byte:02x}").unwrap();
    }
    encoded
}
fn hex(text: &str) -> Vec<u8> {
    text.as_bytes()
        .as_chunks::<2>()
        .0
        .iter()
        .map(|c| u8::from_str_radix(std::str::from_utf8(c).unwrap(), 16).unwrap())
        .collect()
}

#[test]
fn independent_openssl_vectors_cover_all_tls_padding_and_record_boundaries() {
    let vectors = include_str!("fixtures/tls12_cbc4_vectors.tsv");
    let mut seen = 0;
    for row in vectors.lines().filter(|l| !l.starts_with('#')).skip(1) {
        let f: Vec<_> = row.split('\t').collect();
        assert_eq!(f.len(), 9);
        let bits = f[1].parse().unwrap();
        let seq = u64::from_str_radix(f[2], 16).unwrap();
        let typ = ContentType::from(f[3].parse::<u8>().unwrap());
        let mut ciphertext = hex(f[8]);
        let public_shape = ciphertext.len() >= 48
            && ciphertext.len() <= 18432
            && (ciphertext.len() - 16).is_multiple_of(16);
        let mut dec = suite(bits)
            .aead_alg
            .decrypter_with_mac(key(bits), &[], &mac_key());
        match dec.decrypt(
            InboundOpaqueMessage::new(typ, ProtocolVersion::TLSv1_2, &mut ciphertext),
            seq,
        ) {
            Ok(plain) => {
                assert_eq!(f[6], "-", "unexpected accepted {}", f[0]);
                assert_eq!(plain.payload.len(), f[4].parse::<usize>().unwrap());
                assert_eq!(hash(plain.payload), f[7], "{} bits={bits}", f[0]);
                assert_eq!(plain.typ, typ);
            }
            Err(error) => {
                assert_eq!(format!("{error:?}"), f[6], "{} bits={bits}", f[0]);
                if public_shape {
                    assert!(
                        ciphertext.iter().all(|&b| b == 0),
                        "failed decrypted buffer not cleared: {}",
                        f[0]
                    );
                }
            }
        }
        seen += 1;
    }
    assert_eq!(seen, 568);
}

#[test]
fn defaults_stay_aead_and_cbc_is_explicit_appended_once() {
    let base = aws_lc_rs::default_provider();
    let old: Vec<_> = base
        .cipher_suites
        .iter()
        .map(|s| u16::from(s.suite()))
        .collect();
    assert_eq!(
        old,
        vec![
            0x1302, 0x1301, 0x1303, 0xc02c, 0xc02b, 0xcca9, 0xc030, 0xc02f, 0xcca8
        ]
    );
    let compat = aws_lc_rs::with_tls12_cbc(base.clone()).unwrap();
    assert_eq!(
        &compat.cipher_suites[..base.cipher_suites.len()],
        base.cipher_suites
    );
    let added: Vec<_> = compat.cipher_suites[base.cipher_suites.len()..]
        .iter()
        .map(|s| u16::from(s.suite()))
        .collect();
    assert_eq!(added, vec![0xc009, 0xc00a, 0xc013, 0xc014]);
    assert_eq!(
        aws_lc_rs::with_tls12_cbc(compat.clone())
            .unwrap()
            .cipher_suites,
        compat.cipher_suites
    );
    for candidate in aws_lc_rs::TLS12_CBC_CIPHER_SUITES.iter().copied() {
        let SupportedCipherSuite::Tls12(s) = candidate else {
            panic!("CBC must remain TLS1.2")
        };
        assert_eq!(s.aead_alg.mac_key_len(), 20);
        assert_eq!(s.aead_alg.key_block_shape().fixed_iv_len, 0);
        assert_eq!(s.aead_alg.key_block_shape().explicit_nonce_len, 0);
        assert!(!s.fips());
    }
}

#[test]
fn random_explicit_iv_and_fragmented_outbound_chunks_have_real_authenticated_data() {
    for bits in [128, 256] {
        let alg = suite(bits).aead_alg;
        let mut enc = alg.encrypter_with_mac(key(bits), &[], &[], &mac_key());
        let mut ivs = std::collections::BTreeSet::new();
        for seq in 0..32u64 {
            let chunks: [&[u8]; 4] = [b"abc", b"", b"defghij", b"klmnop"];
            let plain = OutboundPlainMessage {
                typ: ContentType::ApplicationData,
                version: ProtocolVersion::TLSv1_2,
                payload: OutboundChunks::new(&chunks),
            };
            let mut encrypted = enc.encrypt(plain, seq).unwrap();
            assert_eq!(
                encrypted.payload.as_ref().len(),
                enc.encrypted_payload_len(16)
            );
            ivs.insert(encrypted.payload.as_ref()[..16].to_vec());
            let mut dec = alg.decrypter_with_mac(key(bits), &[], &mac_key());
            let result = dec
                .decrypt(
                    InboundOpaqueMessage::new(
                        ContentType::ApplicationData,
                        ProtocolVersion::TLSv1_2,
                        encrypted.payload.as_mut(),
                    ),
                    seq,
                )
                .unwrap();
            assert_eq!(result.payload, b"abcdefghijklmnop");
        }
        assert_eq!(ivs.len(), 32, "IV freshness sanity, not a randomness proof");
    }
}

#[test]
fn every_ciphertext_byte_mutation_and_wrong_header_authentication_fails_closed() {
    let vector = include_str!("fixtures/tls12_cbc4_vectors.tsv")
        .lines()
        .find(|l| l.starts_with("padding-15\t128\t"))
        .unwrap();
    let f: Vec<_> = vector.split('\t').collect();
    let original = hex(f[8]);
    let seq = u64::from_str_radix(f[2], 16).unwrap();
    for at in 0..original.len() {
        let mut corrupt = original.clone();
        corrupt[at] ^= 1;
        let mut dec = suite(128)
            .aead_alg
            .decrypter_with_mac(key(128), &[], &mac_key());
        assert_eq!(
            dec.decrypt(
                InboundOpaqueMessage::new(
                    ContentType::ApplicationData,
                    ProtocolVersion::TLSv1_2,
                    &mut corrupt
                ),
                seq
            )
            .err(),
            Some(Error::DecryptError)
        );
    }
    for (typ, version) in [
        (ContentType::Alert, ProtocolVersion::TLSv1_2),
        (ContentType::ApplicationData, ProtocolVersion::TLSv1_1),
    ] {
        let mut corrupt = original.clone();
        let mut dec = suite(128)
            .aead_alg
            .decrypter_with_mac(key(128), &[], &mac_key());
        assert_eq!(
            dec.decrypt(InboundOpaqueMessage::new(typ, version, &mut corrupt), seq)
                .err(),
            Some(Error::DecryptError)
        );
    }
}

#[test]
fn malformed_public_lengths_legacy_factories_and_missing_mac_never_guess_a_key() {
    let alg = suite(128).aead_alg;
    for n in [0, 1, 15, 16, 31, 32, 47, 49, 63, 65, 18433] {
        let mut data = vec![0u8; n];
        let mut dec = alg.decrypter_with_mac(key(128), &[], &mac_key());
        assert_eq!(
            dec.decrypt(
                InboundOpaqueMessage::new(
                    ContentType::ApplicationData,
                    ProtocolVersion::TLSv1_2,
                    &mut data
                ),
                0
            )
            .err(),
            Some(Error::DecryptError)
        );
    }
    for mac in [&[][..], &[0u8; 19][..], &[0u8; 21][..]] {
        let mut enc = alg.encrypter_with_mac(key(128), &[], &[], mac);
        assert_eq!(
            enc.encrypt(
                OutboundPlainMessage {
                    typ: ContentType::ApplicationData,
                    version: ProtocolVersion::TLSv1_2,
                    payload: OutboundChunks::Single(b"public test")
                },
                0
            )
            .err(),
            Some(Error::EncryptError)
        );
    }
    let mut legacy = alg.encrypter(key(128), &[], &[]);
    assert_eq!(
        legacy
            .encrypt(
                OutboundPlainMessage {
                    typ: ContentType::ApplicationData,
                    version: ProtocolVersion::TLSv1_2,
                    payload: OutboundChunks::Single(b"public test")
                },
                0
            )
            .err(),
        Some(Error::EncryptError)
    );
    assert!(alg.extract_keys(key(128), &[], &[]).is_err());
}
