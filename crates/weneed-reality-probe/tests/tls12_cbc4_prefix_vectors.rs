// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Independent OpenSSL vectors target the shared-AAD acceptance argument.
use aws_lc_rs::digest;
use rustls::crypto::aws_lc_rs::cipher_suite;
use rustls::crypto::cipher::{AeadKey, InboundOpaqueMessage};
use rustls::{ContentType, Error, ProtocolVersion, SupportedCipherSuite};
use std::fmt::Write as _;

fn hex(text: &str) -> Vec<u8> {
    text.as_bytes()
        .as_chunks::<2>()
        .0
        .iter()
        .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
        .collect()
}

#[test]
fn public_lengths_all_last_bytes_and_wrong_aad_are_not_confused() {
    let mut count = 0;
    for row in include_str!("fixtures/tls12_cbc4_prefix_vectors.tsv")
        .lines()
        .filter(|line| !line.starts_with('#'))
        .skip(1)
    {
        let fields: Vec<_> = row.split('\t').collect();
        let bits: usize = fields[1].parse().unwrap();
        let (suite, key) = if bits == 128 {
            (
                cipher_suite::TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA,
                AeadKey::from_128_bit(std::array::from_fn(|i| 0x10 + u8::try_from(i).unwrap())),
            )
        } else {
            (
                cipher_suite::TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA,
                AeadKey::from(std::array::from_fn(|i| 0x10 + u8::try_from(i).unwrap())),
            )
        };
        let SupportedCipherSuite::Tls12(suite) = suite else {
            panic!("TLS1.2 suite required")
        };
        let mut decrypter = suite.aead_alg.decrypter_with_mac(
            key,
            &[],
            &std::array::from_fn::<_, 20, _>(|i| 0xa0 + u8::try_from(i).unwrap()),
        );
        let mut ciphertext = hex(fields[8]);
        let result = decrypter.decrypt(
            InboundOpaqueMessage::new(
                ContentType::ApplicationData,
                ProtocolVersion::TLSv1_2,
                &mut ciphertext,
            ),
            u64::from_str_radix(fields[2], 16).unwrap(),
        );
        if fields[6] == "-" {
            let plain = result.unwrap_or_else(|e| panic!("{}: {e:?}", fields[0]));
            assert_eq!(plain.payload.len(), fields[4].parse::<usize>().unwrap());
            let mut hash = String::new();
            for byte in digest::digest(&digest::SHA256, plain.payload).as_ref() {
                write!(hash, "{byte:02x}").unwrap();
            }
            assert_eq!(hash, fields[7], "{}", fields[0]);
        } else {
            assert!(matches!(result, Err(Error::DecryptError)), "{}", fields[0]);
            assert!(ciphertext.iter().all(|byte| *byte == 0), "{}", fields[0]);
        }
        count += 1;
    }
    assert_eq!(count, 5624);
}
