// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Pure-Rust (`--no-default-features`) verification of `SharedKey`, `SharedKeyError`,
//! `account_id`, `derive_handshake_timeout`, `AuthKeys`, FIPS 180-4 SHA-256,
//! and RFC 4231 HMAC-SHA256 vectors.

use std::time::Duration;

use weneed_nowhere_wire::{
    AuthError, AuthKeys, AuthRole, AuthTransport, PureSha256, SharedKey, SharedKeyError,
    account_id, account_id_from_ascii, constant_time_eq_pure, derive_handshake_timeout,
    derive_handshake_timeout_from_ascii, hmac_sha256_pure, sha256_pure,
};

fn encode_hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        use std::fmt::Write as _;
        write!(&mut out, "{b:02x}").expect("infallible String write");
    }
    out
}

fn decode_hex(hex: &str) -> Vec<u8> {
    assert_eq!(hex.len() % 2, 0, "hex length must be even");
    let mut out = Vec::with_capacity(hex.len() / 2);
    for &pair in hex.as_bytes().as_chunks::<2>().0 {
        let hi = char::from(pair[0]).to_digit(16).expect("valid high nibble");
        let lo = char::from(pair[1]).to_digit(16).expect("valid low nibble");
        out.push(u8::try_from((hi << 4) | lo).expect("fits u8"));
    }
    out
}

#[test]
fn pure_shared_key_account_id_timeout_and_official_auth_vectors() {
    let key = SharedKey::parse("0123456789abcdef0123456789abcdef").expect("valid key");
    assert_eq!(key.as_str(), "0123456789abcdef0123456789abcdef");
    assert_eq!(derive_handshake_timeout(&key), Duration::from_millis(9100));
    assert_eq!(
        derive_handshake_timeout_from_ascii(key.as_ascii_bytes()),
        Duration::from_millis(9100)
    );

    let acct = account_id(&key);
    assert_eq!(acct, key.account_id());
    assert_eq!(acct, account_id_from_ascii(key.as_ascii_bytes()));
    assert!(acct.starts_with("nowhere:"));
    assert_eq!(acct.len(), "nowhere:".len() + 12);

    assert_eq!(
        SharedKey::parse("0123456789ABCDEF0123456789abcdef"),
        Err(SharedKeyError::InvalidFormat)
    );
    assert_eq!(SharedKey::parse("short"), Err(SharedKeyError::InvalidFormat));

    let keys = AuthKeys::derive(&key);
    assert_eq!(
        encode_hex(keys.salt()),
        "ac19b63a0ed76832917590b43802fe8ca5b13a7e09dbb78d3a6194b5b78223e5"
    );
    assert_eq!(
        encode_hex(keys.auth_root()),
        "ec0a6b441f3cf02652e0e7d0c11806607bd1f74b69f83c6d3d329752c4995ff2"
    );
    assert_eq!(
        encode_hex(keys.vector_key()),
        "1b5bddc7018f44cece1942211f94e5302c86827fda2e29bb4676ab667e5c95fb"
    );
    assert_eq!(
        encode_hex(keys.egress_key()),
        "ed65a35aa30c34a39c0c64ec1e0fd6d2d29aab3b25e9b62076caf0227566b9ce"
    );

    let exporter: [u8; 32] =
        decode_hex("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f")
            .try_into()
            .expect("32B");
    let vec_tls = keys.compute_frame(AuthRole::Vector, AuthTransport::Tls, &exporter);
    assert_eq!(
        encode_hex(vec_tls.as_bytes()),
        "1a26d8eb72ead8a223b54fd1f04f8e32"
    );
    let egr_quic = keys.compute_frame(AuthRole::Egress, AuthTransport::Quic, &exporter);
    assert_eq!(
        encode_hex(egr_quic.as_bytes()),
        "6da768d4a7db51fde70970347401554c"
    );
    assert_eq!(
        keys.authenticate_frame(egr_quic.as_bytes(), AuthTransport::Quic, &exporter, false),
        Err(AuthError::EgressDisallowed)
    );
    assert_eq!(
        keys.authenticate_frame(egr_quic.as_bytes(), AuthTransport::Quic, &exporter, true),
        Ok(AuthRole::Egress)
    );
}

#[test]
fn fips180_4_sha256_and_rfc4231_hmac_sha256_vectors() {
    // FIPS 180-4 empty, "abc", and 56-byte two-block padding boundary
    assert_eq!(
        encode_hex(&sha256_pure(b"")),
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    );
    assert_eq!(
        encode_hex(&sha256_pure(b"abc")),
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );
    let two_block_msg = b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq";
    assert_eq!(
        encode_hex(&sha256_pure(two_block_msg)),
        "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
    );

    // Streaming split across 5-byte chunks matches one-shot
    let mut streaming = PureSha256::new();
    for chunk in two_block_msg.chunks(5) {
        streaming.update(chunk);
    }
    assert_eq!(streaming.finalize(), sha256_pure(two_block_msg));

    // RFC 4231 Test Case 2 ("Jefe")
    assert_eq!(
        encode_hex(&hmac_sha256_pure(b"Jefe", b"what do ya want for nothing?")),
        "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
    );

    // RFC 4231 Test Case 6 & 7 (131-byte > 64B key with single-block and 152-byte multi-block data)
    let long_key = [0xaau8; 131];
    assert_eq!(
        encode_hex(&hmac_sha256_pure(
            &long_key,
            b"Test Using Larger Than Block-Size Key - Hash Key First"
        )),
        "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54"
    );
    assert_eq!(
        encode_hex(&hmac_sha256_pure(
            &long_key,
            b"This is a test using a larger than block-size key and a larger than block-size data. The key needs to be hashed before being used by the HMAC algorithm."
        )),
        "9b09ffa71b942fcb27635fbcd5b0e944bfdc63644f0713938a7f51535c3a35e2"
    );

    assert!(constant_time_eq_pure(b"abcdef", b"abcdef"));
    assert!(!constant_time_eq_pure(b"abcdef", b"abcdeg"));
    assert!(!constant_time_eq_pure(b"abc", b"abcd"));
}
