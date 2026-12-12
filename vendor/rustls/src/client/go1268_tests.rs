//! Socket-free policy/serializer branch controls against the frozen Go source.
//!
//! The no-AES test changes only the private profile state's already-selected
//! hardware-policy bit. It does not change CPUID, the crypto provider, or Go's
//! production source, and does not qualify a native no-AES machine. Both paths
//! use real hybrid key generation, the shared X25519 fallback, apply_extensions,
//! cipher_suites, the normal ClientHello codec, and the normal record encoder.

#![cfg(all(
    feature = "aws_lc_rs",
    feature = "std",
    feature = "tls12",
    not(feature = "fips")
))]

use super::*;
use crate::msgs::codec::Codec;
use crate::msgs::enums::Compression;
use crate::msgs::handshake::{
    ClientHelloPayload, HandshakeMessagePayload, HandshakePayload, Random, ServerNamePayload,
    SessionId, SupportedProtocolVersions,
};
use crate::msgs::message::{Message, MessagePayload, PlainMessage};
use crate::sync::Arc;

const AES_REFERENCE: &[u8] = include_bytes!("testdata/go1268/aes-dns-raw.bin");
const NO_AES_REFERENCE: &[u8] = include_bytes!("testdata/go1268/noaes-policy-dns-raw.bin");

#[test]
fn go1268_native_hardware_policy_uses_the_frozen_serializer() {
    let (wire, native_aes) = encode_policy_branch(false);
    let reference = if native_aes {
        AES_REFERENCE
    } else {
        NO_AES_REFERENCE
    };
    std::println!("Go 1.26.8 native AES/GCM policy: {native_aes}; TCP sockets: 0");
    assert_eq!(
        normalize_full_record(&wire),
        normalize_full_record(reference)
    );
}

#[test]
fn go1268_no_aes_policy_uses_the_frozen_serializer() {
    let (wire, aes_selected) = encode_policy_branch(true);
    assert!(!aes_selected);
    assert_eq!(
        normalize_full_record(&wire),
        normalize_full_record(NO_AES_REFERENCE)
    );
    // Ensure the test is sensitive to the AES/ChaCha policy difference rather
    // than accidentally comparing two fixtures with the same cipher ordering.
    assert_ne!(
        normalize_full_record(AES_REFERENCE),
        normalize_full_record(NO_AES_REFERENCE)
    );
}

fn encode_policy_branch(force_no_aes: bool) -> (Vec<u8>, bool) {
    let config = ClientConfig::builder_with_provider(Arc::new(
        crate::crypto::aws_lc_rs::golang_1_26_8_provider().unwrap(),
    ))
    .with_protocol_versions(&[&crate::version::TLS13, &crate::version::TLS12])
    .unwrap()
    .with_root_certificates(crate::RootCertStore::empty())
    .with_no_client_auth()
    .with_client_hello_profile(ClientHelloProfile::Golang1_26_8);
    let server_name = ServerName::try_from("example.com").unwrap();
    let extra = ClientExtensionsInput::from_alpn(Vec::new());
    let mut state = ClientHelloProfileState::new(
        ClientHelloProfile::Golang1_26_8,
        &config,
        &server_name,
        &extra,
        false,
        None,
    )
    .unwrap();
    if force_no_aes {
        state.go_aes_gcm_preferred = false;
    }
    let selected_aes = state.go_aes_gcm_preferred;
    let primary = config.provider.kx_groups[0].start().unwrap();
    assert_eq!(primary.group(), NamedGroup::X25519MLKEM768);
    let (component, fallback) = primary.hybrid_component().unwrap();
    assert_eq!(component, NamedGroup::X25519);
    assert_eq!(primary.pub_key().len(), 1216);
    assert_eq!(&primary.pub_key()[1184..], fallback);
    assert!(state.reuses_hybrid_component());

    let ServerName::DnsName(dns_name) = &server_name else {
        unreachable!("the fixture uses a DNS identity")
    };
    let mut extensions = ClientExtensions {
        server_name: Some(ServerNamePayload::from(dns_name)),
        supported_versions: Some(SupportedProtocolVersions {
            tls12: true,
            tls13: true,
        }),
        key_shares: Some(vec![
            KeyShareEntry::new(primary.group(), primary.pub_key()),
            KeyShareEntry::new(component, fallback),
        ]),
        ..Default::default()
    };
    assert!(state
        .apply_extensions(&mut extensions, true, false)
        .unwrap()
        .is_none());
    let hello = ClientHelloPayload {
        client_version: ProtocolVersion::TLSv1_2,
        random: Random::new(config.provider.secure_random).unwrap(),
        session_id: SessionId::random(config.provider.secure_random).unwrap(),
        cipher_suites: state.cipher_suites(),
        compression_methods: vec![Compression::Null],
        extensions: Box::new(extensions),
    };
    let encoded_handshake = HandshakeMessagePayload(HandshakePayload::ClientHello(hello));
    assert!(encoded_handshake.get_encoding().len() < 16384);
    let plain = PlainMessage::from(Message {
        version: ProtocolVersion::TLSv1_0,
        payload: MessagePayload::handshake(encoded_handshake),
    });
    (plain.into_unencrypted_opaque().encode(), selected_aes)
}

/// Normalize only the declared dynamic bytes, keeping every structural byte,
/// length, cipher, extension payload/order, and record header in the comparison.
/// Validate the real hybrid/fallback relationship before erasing either share.
fn normalize_full_record(wire: &[u8]) -> Vec<u8> {
    assert_eq!(&wire[..3], &[22, 3, 1]);
    assert_eq!(read_u16(wire, 3), wire.len() - 5);
    assert_eq!(wire[5], 1);
    assert_eq!(
        (usize::from(wire[6]) << 16) | (usize::from(wire[7]) << 8) | usize::from(wire[8]),
        wire.len() - 9
    );
    assert_eq!(&wire[9..11], &[3, 3]);
    let mut normalized = wire.to_vec();
    normalized[11..43].fill(0);
    let session_len = usize::from(wire[43]);
    assert_eq!(session_len, 32);
    normalized[44..44 + session_len].fill(0);
    let mut cursor = 44 + session_len;
    let ciphers = read_u16(wire, cursor);
    cursor += 2 + ciphers;
    let compression = usize::from(wire[cursor]);
    cursor += 1 + compression;
    let extensions_len = read_u16(wire, cursor);
    cursor += 2;
    assert_eq!(cursor + extensions_len, wire.len());
    let mut saw_key_share = false;
    while cursor < wire.len() {
        let extension = read_u16(wire, cursor);
        let length = read_u16(wire, cursor + 2);
        cursor += 4;
        let end = cursor + length;
        assert!(end <= wire.len());
        if extension == 51 {
            assert!(!saw_key_share);
            saw_key_share = true;
            assert_eq!(read_u16(wire, cursor), length - 2);
            let hybrid_header = cursor + 2;
            assert_eq!(read_u16(wire, hybrid_header), 0x11ec);
            assert_eq!(read_u16(wire, hybrid_header + 2), 1216);
            let hybrid = hybrid_header + 4;
            let fallback_header = hybrid + 1216;
            assert_eq!(read_u16(wire, fallback_header), 0x001d);
            assert_eq!(read_u16(wire, fallback_header + 2), 32);
            let fallback = fallback_header + 4;
            assert_eq!(fallback + 32, end);
            assert_eq!(&wire[hybrid + 1184..hybrid + 1216], &wire[fallback..end]);
            normalized[hybrid..hybrid + 1216].fill(0);
            normalized[fallback..end].fill(0);
        }
        cursor = end;
    }
    assert!(saw_key_share);
    normalized
}

fn read_u16(bytes: &[u8], offset: usize) -> usize {
    usize::from(u16::from_be_bytes([bytes[offset], bytes[offset + 1]]))
}
