// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::fmt::Write as _;

use aws_lc_rs::digest::{SHA256, digest};
use weneed_vless_encryption::{
    CryptoRandom, HeaderMasker, MLKEM768_CIPHERTEXT_LEN, RecordCipher, derive_key,
    derive_key_bytes, mask_headers, mlkem768_decapsulate, mlkem768_encapsulate,
    mlkem768_public_key_from_seed, seal_record, x25519_public_key, x25519_shared_key,
};

const MLKEM_PUBLIC_SHA256: &str =
    "20e4492b2ebbea2a4ff0778154e90149a99947dfa75fad14450ea573aee5cf9f";
const MLKEM_CIPHERTEXT_SHA256: &str =
    "da983f19589314022b76265e481137801b27af0662f596e4052d685e8848187e";
const MLKEM_SHARED_SHA256: &str =
    "576778c7e37d8834c8b9330078c458479b8f08d9df1074336ff5bc79e60697d1";
const X25519_PUBLIC_SHA256: &str =
    "43245507d14712c032b5bac48cc4d918ad48e914f23e480bc6300b973395ba93";
const X25519_SHARED_SHA256: &str =
    "ed5aa2a23520e67e6ac5ab9a70a42a994e8f787b7d88cc5fe2aef6dac056e2ec";
const BLAKE3_DERIVED_SHA256: &str =
    "e2acd22ae9a9140b339b6043e8067bea63168c6f35dbd74ccce1c4f6d3d936a0";
const BLAKE3_BINARY_CONTEXT_SHA256: &str =
    "5f81a5d4ad8cd33fa89081defd2d7a27ac386d4091c110286c333c336224b52a";
const AES_GCM_CIPHER_SHA256: &str =
    "8852d5d9345b0f3c1822bb250c2bcccc1daf8ad5e5ef1852716737b0304ca5fb";
const CHACHA_CIPHER_SHA256: &str =
    "a6bc1f30f62a9ef32b6ad9bbf8d12693ffa455ba3e7735c1a8213ebcdb59e40a";
const CTR_HEADERS_SHA256: &str = "1b35d345c635548506972712b3fc49be00c25e729b36d89b0bc0d37f5fa15aff";

struct ExactRandom {
    bytes: [u8; 32],
    used: bool,
}

impl ExactRandom {
    const fn from_bytes(bytes: [u8; 32]) -> Self {
        Self { bytes, used: false }
    }
}

impl CryptoRandom for ExactRandom {
    fn fill(&mut self, output: &mut [u8]) -> Result<(), weneed_vless_encryption::RandomError> {
        assert!(
            !self.used,
            "deterministic source was consumed more than once"
        );
        assert_eq!(output.len(), self.bytes.len());
        output.copy_from_slice(&self.bytes);
        self.used = true;
        Ok(())
    }
}

#[test]
fn go_mlkem768_seed_encapsulation_and_decapsulation_contract() {
    let seed = [
        0xce, 0x78, 0x96, 0x56, 0xa7, 0x54, 0x69, 0xeb, 0x8f, 0x94, 0xd8, 0xad, 0xbd, 0xec, 0x2b, 0x63,
        0xce, 0x67, 0xef, 0x59, 0x93, 0x81, 0x29, 0x38, 0xe8, 0xd4, 0x71, 0xcd, 0x04, 0xdf, 0xed, 0x0b,
        0x99, 0x62, 0x43, 0x52, 0x06, 0x25, 0xea, 0x78, 0xdc, 0x36, 0xb8, 0x6e, 0x20, 0xf4, 0x55, 0x8b,
        0x00, 0x13, 0xcc, 0x5c, 0x38, 0x0a, 0x4a, 0x1c, 0x4e, 0xb1, 0xc1, 0xd7, 0xa5, 0xbd, 0x8f, 0x7c,
    ];
    let public_key = mlkem768_public_key_from_seed(&seed).expect("ML-KEM seed must expand");
    assert_eq!(fingerprint(public_key.as_slice()), MLKEM_PUBLIC_SHA256);

    let mut random = ExactRandom::from_bytes([
        0x55, 0x77, 0x44, 0x56, 0x49, 0x7f, 0x30, 0x5d, 0x4f, 0x8e, 0xf3, 0xbf, 0x93, 0xef, 0xbd, 0x55,
        0x08, 0x5f, 0x00, 0xe1, 0xf6, 0xf6, 0xe4, 0xf4, 0x43, 0xf8, 0xf5, 0x76, 0x8c, 0x81, 0x84, 0x80,
    ]);
    let exchange = mlkem768_encapsulate(&public_key, &mut random)
        .expect("ML-KEM encapsulation must accept the Go key");
    assert!(random.used);
    assert_eq!(exchange.ciphertext.len(), MLKEM768_CIPHERTEXT_LEN);
    assert_eq!(
        fingerprint(exchange.ciphertext.as_slice()),
        MLKEM_CIPHERTEXT_SHA256
    );
    assert_eq!(
        fingerprint(exchange.shared_key.as_slice()),
        MLKEM_SHARED_SHA256
    );

    let decapsulated = mlkem768_decapsulate(&seed, &exchange.ciphertext)
        .expect("ML-KEM ciphertext must decapsulate");
    assert_eq!(fingerprint(decapsulated.as_slice()), MLKEM_SHARED_SHA256);
}

#[test]
fn go_x25519_key_and_agreement_contract() {
    let private_a = [
        0x55, 0xe9, 0xbc, 0x11, 0xba, 0x22, 0xc1, 0x1e, 0x19, 0xf2, 0x09, 0x6e, 0xd4, 0x67, 0xc2, 0x5a,
        0x83, 0x23, 0x66, 0x26, 0xca, 0x83, 0x03, 0xa0, 0x03, 0x9b, 0xe8, 0x34, 0x97, 0x25, 0x33, 0x0a,
    ];
    let private_b = [
        0x98, 0xcd, 0x49, 0xea, 0x51, 0xc1, 0x79, 0xae, 0x66, 0x20, 0x81, 0xf4, 0x4c, 0x8c, 0xa8, 0xc7,
        0xf0, 0x42, 0x9a, 0xba, 0x31, 0x0d, 0x85, 0x88, 0x0c, 0x02, 0x2e, 0x4c, 0x0e, 0x4e, 0xe3, 0x2a,
    ];
    let public_a = x25519_public_key(&private_a).expect("X25519 key A must parse");
    let public_b = x25519_public_key(&private_b).expect("X25519 key B must parse");
    assert_eq!(fingerprint(&public_a), X25519_PUBLIC_SHA256);
    let shared_a = x25519_shared_key(&private_a, &public_b).expect("agreement A must succeed");
    let shared_b = x25519_shared_key(&private_b, &public_a).expect("agreement B must succeed");
    assert_eq!(fingerprint(shared_a.as_slice()), X25519_SHARED_SHA256);
    assert_eq!(fingerprint(shared_b.as_slice()), X25519_SHARED_SHA256);
}

#[test]
fn go_blake3_and_record_aead_contract() {
    let key_material = [
        0xc1, 0x26, 0x79, 0xb4, 0x66, 0xcb, 0xbf, 0x10, 0xa7, 0x09, 0x6a, 0xd6, 0xf1, 0xe2, 0x08, 0xf4,
        0x27, 0xe5, 0x6b, 0x46, 0xe3, 0xe9, 0x6c, 0x41, 0xfe, 0x13, 0x02, 0x72, 0xc5, 0x43, 0xd1, 0xe6,
        0x58, 0x4b, 0x1f, 0xcf, 0x2c, 0x62, 0x7e, 0x77, 0x7b, 0x71, 0x3c, 0x40, 0xe7, 0x30, 0x83, 0x71,
        0xb9, 0x84, 0x17, 0x2d, 0x89, 0x2d, 0xa8, 0xcf, 0x29, 0x0d, 0xb9, 0x8b, 0xbb, 0x3f, 0x18, 0xa2,
    ];
    let derived = derive_key("phase3-aead-context-v1", &key_material);
    assert_eq!(fingerprint(derived.as_slice()), BLAKE3_DERIVED_SHA256);
    let binary_derived = derive_key_bytes(&[0, 255, 128, 1, 23, 3, 3, 0, 32], &key_material);
    assert_eq!(
        fingerprint(binary_derived.as_slice()),
        BLAKE3_BINARY_CONTEXT_SHA256
    );

    let mut nonce = [0_u8; 12];
    nonce[11] = 1;
    let aad = [23, 3, 3, 0, 32];
    let plaintext = b"phase3-record-vector";
    let aes = seal_record(RecordCipher::Aes256Gcm, &derived, &nonce, plaintext, &aad)
        .expect("AES-GCM sealing must succeed");
    let chacha = seal_record(
        RecordCipher::ChaCha20Poly1305,
        &derived,
        &nonce,
        plaintext,
        &aad,
    )
    .expect("ChaCha20-Poly1305 sealing must succeed");
    assert_eq!(fingerprint(&aes), AES_GCM_CIPHER_SHA256);
    assert_eq!(fingerprint(&chacha), CHACHA_CIPHER_SHA256);
}

#[test]
fn go_aes_ctr_header_mask_contract() {
    let key_material = [
        0x04, 0x68, 0x04, 0xe5, 0xb3, 0x02, 0xef, 0x30, 0xe2, 0xd6, 0x0b, 0x6f, 0x62, 0xa5, 0x18, 0xae,
        0x6e, 0x19, 0x5d, 0x2c, 0x24, 0xca, 0x0a, 0xd2, 0xc0, 0xea, 0xc7, 0xc4, 0x4f, 0x43, 0xd9, 0x4c,
        0x63, 0x83, 0x15, 0xb0, 0x8d, 0x48, 0xbf, 0x08, 0xcf, 0x0a, 0x8d, 0x9f, 0xf3, 0xd3, 0x54, 0x96,
        0x49, 0x39, 0xa6, 0x4d, 0xba, 0x23, 0x8f, 0x5f, 0x86, 0x36, 0x1a, 0xb3, 0xa7, 0xe3, 0xb2, 0x9f,
    ];
    let iv_full = [
        0xca, 0xc8, 0xba, 0x2c, 0x9c, 0x3c, 0x40, 0x6f, 0x31, 0x26, 0x60, 0x9a, 0x72, 0xfd, 0xfc, 0xd1,
        0x75, 0xe8, 0x50, 0xe5, 0xf5, 0x85, 0x06, 0xb7, 0x03, 0xf3, 0x6b, 0x82, 0xfa, 0xce, 0x87, 0x74,
    ];
    let iv: [u8; 16] = iv_full[..16].try_into().expect("fixed IV length");
    let headers = [23, 3, 3, 0, 37, 23, 3, 3, 1, 19];
    let masked_headers = mask_headers(&key_material, &iv, &headers).expect("CTR mask must succeed");
    assert_eq!(fingerprint(&masked_headers), CTR_HEADERS_SHA256);

    let mut first: [u8; 5] = headers[..5].try_into().unwrap();
    let mut second: [u8; 5] = headers[5..].try_into().unwrap();
    let mut header_masker = HeaderMasker::new(&key_material, &iv);
    header_masker.apply(&mut first).unwrap();
    header_masker.apply(&mut second).unwrap();
    assert_eq!(
        [first.as_slice(), second.as_slice()].concat(),
        masked_headers
    );

    let mut unmasker = HeaderMasker::new(&key_material, &iv);
    unmasker.apply(&mut first).unwrap();
    unmasker.apply(&mut second).unwrap();
    assert_eq!([first.as_slice(), second.as_slice()].concat(), headers);
}



fn fingerprint(input: &[u8]) -> String {
    let digest = digest(&SHA256, input);
    let mut output = String::with_capacity(64);
    for byte in digest.as_ref() {
        write!(&mut output, "{byte:02x}").expect("writing to String cannot fail");
    }
    output
}
