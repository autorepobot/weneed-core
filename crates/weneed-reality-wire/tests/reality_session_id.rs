// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::sync::Arc;

use aws_lc_rs::aead::{AES_256_GCM, Aad, LessSafeKey, Nonce, UnboundKey};
use aws_lc_rs::agreement::{self, PrivateKey, UnparsedPublicKey, X25519};
use aws_lc_rs::hkdf::{HKDF_SHA256, Salt};
use weneed_reality_wire::{RealitySessionIdProvider, UnixTimeError, UnixTimeSource};
use rustls::pki_types::ServerName;
use rustls::{ClientConfig, ClientConnection, RootCertStore};

const SERVER_PRIVATE_KEY: [u8; 32] = [
    0x10, 0x32, 0x54, 0x76, 0x98, 0xba, 0xdc, 0xfe, 0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef,
    0xfe, 0xdc, 0xba, 0x98, 0x76, 0x54, 0x32, 0x10, 0x0f, 0x1e, 0x2d, 0x3c, 0x4b, 0x5a, 0x69, 0x78,
];
const SHORT_ID: [u8; 8] = [0x10, 0x20, 0x30, 0x40, 0x50, 0x60, 0x70, 0x80];
const TIMESTAMP: u64 = 1_751_234_567;

#[derive(Debug)]
struct FixedTime(u64);

impl UnixTimeSource for FixedTime {
    fn unix_seconds(&self) -> Result<u64, UnixTimeError> {
        Ok(self.0)
    }
}

fn server_key_pair() -> (PrivateKey, [u8; 32]) {
    let private = PrivateKey::from_private_key(&X25519, &SERVER_PRIVATE_KEY).unwrap();
    let public = private.compute_public_key().unwrap();
    let public: [u8; 32] = public.as_ref().try_into().unwrap();
    (private, public)
}

fn client_config(provider: RealitySessionIdProvider) -> Arc<ClientConfig> {
    Arc::new(
        ClientConfig::builder_with_provider(
            Arc::new(rustls::crypto::aws_lc_rs::default_provider()),
        )
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_root_certificates(RootCertStore::empty())
        .with_no_client_auth()
        .with_client_hello_session_id_provider(Arc::new(provider)),
    )
}

fn capture_client_hello(provider: RealitySessionIdProvider) -> Vec<u8> {
    let server_name = ServerName::try_from("www.microsoft.com")
        .unwrap()
        .to_owned();
    let mut client = ClientConnection::new(client_config(provider), server_name).unwrap();
    let mut wire = Vec::new();
    client.write_tls(&mut wire).unwrap();

    assert_eq!(wire[0], 22);
    let record_len = usize::from(u16::from_be_bytes([wire[3], wire[4]]));
    assert_eq!(wire.len(), 5 + record_len);
    wire[5..].to_vec()
}

fn take_u16(input: &[u8], cursor: &mut usize) -> u16 {
    let value = u16::from_be_bytes([input[*cursor], input[*cursor + 1]]);
    *cursor += 2;
    value
}

fn ordinary_x25519_share(client_hello: &[u8]) -> &[u8] {
    let mut cursor = 38;
    let session_id_len = usize::from(client_hello[cursor]);
    cursor += 1 + session_id_len;

    let cipher_suites_len = usize::from(take_u16(client_hello, &mut cursor));
    cursor += cipher_suites_len;
    let compression_len = usize::from(client_hello[cursor]);
    cursor += 1 + compression_len;
    let extensions_len = usize::from(take_u16(client_hello, &mut cursor));
    let extensions_end = cursor + extensions_len;

    while cursor < extensions_end {
        let extension_type = take_u16(client_hello, &mut cursor);
        let payload_len = usize::from(take_u16(client_hello, &mut cursor));
        let payload_end = cursor + payload_len;
        if extension_type == 51 {
            let shares_len = usize::from(take_u16(client_hello, &mut cursor));
            let shares_end = cursor + shares_len;
            while cursor < shares_end {
                let group = take_u16(client_hello, &mut cursor);
                let key_len = usize::from(take_u16(client_hello, &mut cursor));
                let key = &client_hello[cursor..cursor + key_len];
                cursor += key_len;
                if group == 29 {
                    return key;
                }
            }
            panic!("key_share extension contained no ordinary X25519 share");
        }
        cursor = payload_end;
    }
    panic!("ClientHello contained no key_share extension");
}

fn decrypt_session_id(client_hello: &[u8], server_private: &PrivateKey) -> Vec<u8> {
    let client_public_key = ordinary_x25519_share(client_hello);
    let peer = UnparsedPublicKey::new(&X25519, client_public_key);
    let shared_secret = agreement::agree(server_private, peer, (), |secret| Ok(secret.to_vec()))
        .expect("server-side X25519 must accept the client share");

    let random = &client_hello[6..38];
    let salt = Salt::new(HKDF_SHA256, &random[..20]);
    let pseudo_random_key = salt.extract(&shared_secret);
    let key_material = pseudo_random_key
        .expand(&[b"REALITY"], &AES_256_GCM)
        .unwrap();
    let key = LessSafeKey::new(UnboundKey::from(key_material));
    let nonce = Nonce::try_assume_unique_for_key(&random[20..]).unwrap();

    assert_eq!(client_hello[38], 32);
    let mut ciphertext = client_hello[39..71].to_vec();
    let mut aad = client_hello.to_vec();
    aad[39..71].fill(0);
    key.open_in_place(nonce, Aad::from(aad), &mut ciphertext)
        .unwrap()
        .to_vec()
}

#[test]
fn rustls_client_hello_decrypts_to_xray_reality_plaintext() {
    let (server_private, server_public) = server_key_pair();
    let provider = RealitySessionIdProvider::with_time_source(
        [26, 6, 27],
        server_public,
        &SHORT_ID,
        Arc::new(FixedTime(TIMESTAMP)),
    )
    .unwrap();

    let client_hello = capture_client_hello(provider);
    let plaintext = decrypt_session_id(&client_hello, &server_private);
    let mut expected = [0u8; 16];
    expected[..3].copy_from_slice(&[26, 6, 27]);
    expected[4..8].copy_from_slice(&u32::try_from(TIMESTAMP).unwrap().to_be_bytes());
    expected[8..].copy_from_slice(&SHORT_ID);
    assert_eq!(plaintext, expected);
}

#[test]
fn invalid_server_public_key_fails_before_connection_exists() {
    let provider = RealitySessionIdProvider::with_time_source(
        [26, 6, 27],
        [0; 32],
        &SHORT_ID,
        Arc::new(FixedTime(TIMESTAMP)),
    )
    .unwrap();
    let server_name = ServerName::try_from("www.microsoft.com")
        .unwrap()
        .to_owned();
    let result = ClientConnection::new(client_config(provider), server_name);
    assert!(matches!(
        result,
        Err(rustls::Error::General(message)) if message.contains("X25519 agreement failed")
    ));
}

#[test]
fn out_of_range_timestamp_fails_before_connection_exists() {
    let (_, server_public) = server_key_pair();
    let timestamp = u64::from(u32::MAX) + 1;
    let provider = RealitySessionIdProvider::with_time_source(
        [26, 6, 27],
        server_public,
        &SHORT_ID,
        Arc::new(FixedTime(timestamp)),
    )
    .unwrap();
    let server_name = ServerName::try_from("www.microsoft.com")
        .unwrap()
        .to_owned();
    let result = ClientConnection::new(client_config(provider), server_name);
    assert!(matches!(
        result,
        Err(rustls::Error::General(message)) if message.contains("does not fit in 32 bits")
    ));
}
