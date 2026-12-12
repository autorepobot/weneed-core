// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Socket-free state-machine and capability controls for explicit legacy suites.
use aws_lc_rs::rsa::{Pkcs1PrivateDecryptingKey, PrivateDecryptingKey};
use rustls::client::{ClientHelloProfile, Resumption};
use rustls::crypto::aws_lc_rs::{
    golang_1_26_8_provider, tls12_legacy_compatibility_provider,
};
use rustls::crypto::KeyProvider;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
use rustls::{
    AlertDescription, CertificateError, ClientConfig, ClientConnection, Error, PeerIncompatible,
    PeerMisbehaved, ProtocolVersion, RootCertStore, ServerConfig, ServerConnection,
};
use std::io::{Read, Write};
use std::sync::Arc;
use core::sync::atomic::{AtomicUsize, Ordering};

struct Identity {
    cert: rcgen::Certificate,
    key: rcgen::KeyPair,
}

#[derive(Clone, Copy)]
enum IdentityKind {
    RsaEncryption,
    RsaSignOnly,
    Ecdsa,
}

fn identity(kind: IdentityKind) -> Identity {
    let algorithm = match kind {
        IdentityKind::RsaEncryption | IdentityKind::RsaSignOnly => &rcgen::PKCS_RSA_SHA256,
        IdentityKind::Ecdsa => &rcgen::PKCS_ECDSA_P256_SHA256,
    };
    let key = rcgen::KeyPair::generate_for(algorithm).unwrap();
    let mut params = rcgen::CertificateParams::new(vec!["wire.invalid".to_owned()]).unwrap();
    params.key_usages = match kind {
        // The non-RSA fixture must pass KeyUsage, so its rejection reaches
        // the RSA SPKI check independently of the signing-only control.
        IdentityKind::RsaEncryption | IdentityKind::Ecdsa => vec![
            rcgen::KeyUsagePurpose::DigitalSignature,
            rcgen::KeyUsagePurpose::KeyEncipherment,
        ],
        IdentityKind::RsaSignOnly => {
            vec![rcgen::KeyUsagePurpose::DigitalSignature]
        }
    };
    params.extended_key_usages = vec![
        rcgen::ExtendedKeyUsagePurpose::ServerAuth,
        rcgen::ExtendedKeyUsagePurpose::ClientAuth,
    ];
    let cert = params.self_signed(&key).unwrap();
    Identity { cert, key }
}

fn pair(
    suite: u16,
    trust: bool,
    name: &'static str,
    identity: &Identity,
) -> (ClientConnection, ServerConnection) {
    let mut roots = RootCertStore::empty();
    if trust {
        roots.add(identity.cert.der().clone()).unwrap();
    }
    let mut client = ClientConfig::builder_with_provider(Arc::new(
        tls12_legacy_compatibility_provider().unwrap(),
    ))
    .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])
    .unwrap()
    .with_root_certificates(roots)
    .with_no_client_auth();
    client.resumption = Resumption::disabled();

    let mut provider = tls12_legacy_compatibility_provider().unwrap();
    provider.cipher_suites.retain(|s| u16::from(s.suite()) == suite);
    let server = ServerConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(&[&rustls::version::TLS12])
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![identity.cert.der().clone()],
            PrivatePkcs8KeyDer::from(identity.key.serialize_der()).into(),
        )
        .unwrap();
    (
        ClientConnection::new(Arc::new(client), ServerName::try_from(name).unwrap()).unwrap(),
        ServerConnection::new(Arc::new(server)).unwrap(),
    )
}

fn to_server(client: &mut ClientConnection, server: &mut ServerConnection) -> Result<(), Error> {
    let mut bytes = Vec::new();
    while client.wants_write() {
        client.write_tls(&mut bytes).unwrap();
    }
    for chunk in bytes.chunks(7) {
        server.read_tls(&mut &*chunk).unwrap();
        server.process_new_packets()?;
    }
    Ok(())
}

fn to_client(server: &mut ServerConnection, client: &mut ClientConnection) -> Result<(), Error> {
    let mut bytes = Vec::new();
    while server.wants_write() {
        server.write_tls(&mut bytes).unwrap();
    }
    for chunk in bytes.chunks(3) {
        client.read_tls(&mut &*chunk).unwrap();
        client.process_new_packets()?;
    }
    Ok(())
}

fn handshake(client: &mut ClientConnection, server: &mut ServerConnection) -> Result<(), Error> {
    for _ in 0..24 {
        to_server(client, server)?;
        to_client(server, client)?;
        if !client.is_handshaking()
            && !server.is_handshaking()
            && !client.wants_write()
            && !server.wants_write()
        {
            return Ok(());
        }
    }
    panic!("bounded memory handshake did not converge")
}

fn drain(reader: &mut impl Read, out: &mut Vec<u8>) {
    let mut buf = [0u8; 4096];
    loop {
        match reader.read(&mut buf) {
            Ok(0) => panic!("unexpected application EOF"),
            Ok(read) => out.extend_from_slice(&buf[..read]),
            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => break,
            Err(error) => panic!("application read failed: {error:?}"),
        }
    }
}

fn to_server_data(
    client: &mut ClientConnection,
    server: &mut ServerConnection,
    received: &mut Vec<u8>,
) -> Result<(), Error> {
    let mut bytes = Vec::new();
    while client.wants_write() {
        client.write_tls(&mut bytes).unwrap();
    }
    for chunk in bytes.chunks(64) {
        server.read_tls(&mut &*chunk).unwrap();
        server.process_new_packets()?;
        drain(&mut server.reader(), received);
    }
    Ok(())
}

fn to_client_data(
    server: &mut ServerConnection,
    client: &mut ClientConnection,
    received: &mut Vec<u8>,
) -> Result<(), Error> {
    let mut bytes = Vec::new();
    while server.wants_write() {
        server.write_tls(&mut bytes).unwrap();
    }
    for chunk in bytes.chunks(64) {
        client.read_tls(&mut &*chunk).unwrap();
        client.process_new_packets()?;
        drain(&mut client.reader(), received);
    }
    Ok(())
}

#[test]
fn rsa_public_encryption_uses_pkcs1_and_checks_spki_and_key_usage() {
    let provider = tls12_legacy_compatibility_provider().unwrap();
    let rsa_identity = identity(IdentityKind::RsaEncryption);
    let mut premaster = [0x42; 48];
    premaster[..2].copy_from_slice(&[3, 3]);
    let encrypted = provider
        .key_provider
        .encrypt_tls12_premaster(rsa_identity.cert.der(), &premaster)
        .unwrap();
    assert_eq!(encrypted.len(), 256);

    // This ordinary decrypt is only an independent test oracle, never a Rust
    // server-side TLS premaster implementation or qualification.
    let private = PrivateDecryptingKey::from_pkcs8(&rsa_identity.key.serialize_der()).unwrap();
    let private = Pkcs1PrivateDecryptingKey::new(private).unwrap();
    let mut plaintext = vec![0u8; private.min_output_size()];
    let decrypted = private.decrypt(&encrypted, &mut plaintext).unwrap();
    assert_eq!(decrypted, premaster.as_slice());
    assert_eq!(&decrypted[..2], &[3, 3]);

    for identity in [
        identity(IdentityKind::RsaSignOnly),
        identity(IdentityKind::Ecdsa),
    ] {
        assert!(matches!(
            provider
                .key_provider
                .encrypt_tls12_premaster(identity.cert.der(), &premaster),
            Err(Error::InvalidCertificate(CertificateError::InvalidPurpose))
        ));
    }
}

#[test]
fn static_rsa_server_is_rejected_before_suite_selection_without_tls_decrypter() {
    let identity = identity(IdentityKind::RsaEncryption);
    for suite in [0x009c, 0x009d, 0x002f, 0x0035, 0x000a] {
        let (mut client, mut server) = pair(suite, true, "wire.invalid", &identity);
        let error = to_server(&mut client, &mut server).unwrap_err();
        assert!(
            matches!(
                error,
                Error::PeerIncompatible(
                    PeerIncompatible::NoCipherSuitesInCommon | PeerIncompatible::NoKxGroupsInCommon
                )
            ),
            "suite={suite:04x} error={error:?}"
        );
        assert!(server.negotiated_cipher_suite().is_none());
    }
}

#[derive(Debug)]
struct ObservedRsaKeyProvider;

static OBSERVED_RSA_KEY_PROVIDER: ObservedRsaKeyProvider = ObservedRsaKeyProvider;
static RSA_ENCRYPT_CALLS: AtomicUsize = AtomicUsize::new(0);

impl KeyProvider for ObservedRsaKeyProvider {
    fn load_private_key(
        &self,
        key: PrivateKeyDer<'static>,
    ) -> Result<Arc<dyn rustls::sign::SigningKey>, Error> {
        rustls::crypto::aws_lc_rs::default_provider()
            .key_provider
            .load_private_key(key)
    }

    fn encrypt_tls12_premaster(
        &self,
        certificate: &CertificateDer<'_>,
        premaster: &[u8; 48],
    ) -> Result<Vec<u8>, Error> {
        RSA_ENCRYPT_CALLS.fetch_add(1, Ordering::SeqCst);
        rustls::crypto::aws_lc_rs::default_provider()
            .key_provider
            .encrypt_tls12_premaster(certificate, premaster)
    }
}

fn handshake_record(kind: u8, body: &[u8]) -> Vec<u8> {
    let size = u32::try_from(body.len()).unwrap();
    assert!(size < 1 << 24);
    let mut message = vec![kind];
    message.extend_from_slice(&size.to_be_bytes()[1..]);
    message.extend_from_slice(body);
    let mut record = vec![22, 3, 3];
    record.extend_from_slice(&u16::try_from(message.len()).unwrap().to_be_bytes());
    record.extend_from_slice(&message);
    record
}

fn server_hello_record(client: &mut ClientConnection, suite: u16) -> Vec<u8> {
    let mut first = Vec::new();
    while client.wants_write() {
        client.write_tls(&mut first).unwrap();
    }
    assert_eq!((first[0], first[5]), (22, 1));
    let mut body = vec![3, 3];
    body.extend_from_slice(&[9u8; 32]);
    // A full TLS1.2 handshake must not echo the TLS1.3 compatibility ID.
    body.push(0);
    body.extend_from_slice(&suite.to_be_bytes());
    body.extend_from_slice(&[0, 0, 0]);
    handshake_record(2, &body)
}

fn receive_handshake(client: &mut ClientConnection, wire: &[u8]) -> Result<(), Error> {
    for fragment in wire.chunks(7) {
        client.read_tls(&mut &*fragment).unwrap();
        client.process_new_packets()?;
    }
    Ok(())
}

fn record_types(mut wire: &[u8]) -> Vec<u8> {
    let mut types = Vec::new();
    while !wire.is_empty() {
        assert!(wire.len() >= 5);
        let size = usize::from(u16::from_be_bytes([wire[3], wire[4]]));
        assert!(wire.len() >= 5 + size);
        types.push(wire[0]);
        wire = &wire[5 + size..];
    }
    types
}

#[test]
fn static_rsa_handshake_rejects_non_rsa_spki_after_certificate_validation() {
    let rsa = identity(IdentityKind::RsaEncryption);
    let ecdsa = identity(IdentityKind::Ecdsa);
    let mut rejected = 0;
    let mut progressed = 0;
    for suite in [0x009c, 0x009d, 0x002f, 0x0035, 0x000a] {
        for (identity, wrong_spki) in [(&rsa, false), (&ecdsa, true)] {
            RSA_ENCRYPT_CALLS.store(0, Ordering::SeqCst);
            let mut provider = tls12_legacy_compatibility_provider().unwrap();
            provider.key_provider = &OBSERVED_RSA_KEY_PROVIDER;
            let mut roots = RootCertStore::empty();
            roots.add(identity.cert.der().clone()).unwrap();
            let profile = if suite == 0x000a {
                ClientHelloProfile::Safari26_3
            } else {
                ClientHelloProfile::Chrome133
            };
            let mut config = ClientConfig::builder_with_provider(Arc::new(provider))
                .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])
                .unwrap()
                .with_root_certificates(roots)
                .with_no_client_auth()
                .with_client_hello_profile(profile);
            config.resumption = Resumption::disabled();
            let mut client = ClientConnection::new(
                Arc::new(config),
                ServerName::try_from("wire.invalid").unwrap(),
            )
            .unwrap();
            client.writer().write_all(b"queued until Finished").unwrap();
            let hello = server_hello_record(&mut client, suite);
            receive_handshake(&mut client, &hello).unwrap();
            assert_eq!(u16::from(client.negotiated_cipher_suite().unwrap().suite()), suite);

            let der = identity.cert.der();
            let mut certificate = Vec::new();
            certificate.extend_from_slice(&u32::try_from(der.len() + 3).unwrap().to_be_bytes()[1..]);
            certificate.extend_from_slice(&u32::try_from(der.len()).unwrap().to_be_bytes()[1..]);
            certificate.extend_from_slice(der);
            receive_handshake(&mut client, &handshake_record(11, &certificate)).unwrap();
            assert_eq!(RSA_ENCRYPT_CALLS.load(Ordering::SeqCst), 0);
            let result = receive_handshake(&mut client, &handshake_record(14, &[]));
            // The normal verifier must finish chain/name validation before
            // this key-provider callback. A peer's early refusal cannot pass.
            assert_eq!(RSA_ENCRYPT_CALLS.load(Ordering::SeqCst), 1);
            let mut byte = [0xa5];
            assert!(client.reader().read(&mut byte).is_err());
            assert_eq!(byte, [0xa5]);
            let mut outgoing = Vec::new();
            while client.wants_write() {
                client.write_tls(&mut outgoing).unwrap();
            }
            let types = record_types(&outgoing);
            assert!(!types.contains(&23), "no application record before Finished");
            if wrong_spki {
                assert_eq!(result.err(), Some(Error::InvalidCertificate(CertificateError::InvalidPurpose)));
                assert_eq!(types, [21]);
                assert_eq!(&outgoing[5..], &[2, u8::from(AlertDescription::UnsupportedCertificate)]);
                rejected += 1;
            } else {
                result.unwrap();
                assert!(client.is_handshaking(), "RSA positive control still awaits server Finished");
                assert_eq!(types, [22, 20, 22]);
                assert_eq!(outgoing[5], 16, "positive control emits ClientKeyExchange");
                progressed += 1;
            }
            println!("static_rsa_spki suite={suite:04x} wrong_spki={wrong_spki} key_provider_calls=1 application_records=0");
        }
    }
    assert_eq!((rejected, progressed), (5, 5));
}

#[test]
fn c012_server_finishes_and_exchanges_real_bidirectional_records() {
    let identity = identity(IdentityKind::RsaEncryption);
    let (mut client, mut server) = pair(0xc012, true, "wire.invalid", &identity);
    handshake(&mut client, &mut server).unwrap();
    for (suite, version, handshaking) in [
        (
            client.negotiated_cipher_suite().unwrap().suite(),
            client.protocol_version(),
            client.is_handshaking(),
        ),
        (
            server.negotiated_cipher_suite().unwrap().suite(),
            server.protocol_version(),
            server.is_handshaking(),
        ),
    ] {
        assert_eq!(
            u16::from(suite),
            0xc012
        );
        assert_eq!(version, Some(ProtocolVersion::TLSv1_2));
        assert!(!handshaking);
    }

    for len in [0usize, 1, 7, 8, 63, 64, 1024, 16_384, 65_536] {
        let client_data: Vec<u8> = (0..len)
            .map(|i| u8::try_from((i * 29 + 7) % 251).unwrap())
            .collect();
        client.writer().write_all(&client_data).unwrap();
        let mut received = Vec::new();
        to_server_data(&mut client, &mut server, &mut received).unwrap();
        assert_eq!(received, client_data);

        let server_data: Vec<u8> = (0..len)
            .map(|i| u8::try_from((i * 29 + 103) % 251).unwrap())
            .collect();
        server.writer().write_all(&server_data).unwrap();
        received.clear();
        to_client_data(&mut server, &mut client, &mut received).unwrap();
        assert_eq!(received, server_data);
    }
}

#[test]
fn tdes_record_limit_closes_instead_of_extending_default_transport_policy() {
    let identity = identity(IdentityKind::RsaEncryption);
    let (mut client, mut server) = pair(0xc012, true, "wire.invalid", &identity);
    handshake(&mut client, &mut server).unwrap();

    let mut wire = Vec::new();
    let mut close_index = None;
    for index in 0..520 {
        client.writer().write_all(&[0x5a]).unwrap();
        let start = wire.len();
        client.write_tls(&mut wire).unwrap();
        assert!(wire.len() > start + 5);
        if wire[start] == 21 {
            close_index = Some(index);
            break;
        }
        assert_eq!(wire[start], 23);
    }
    assert_eq!(close_index, Some(509));
    let after_close = wire.len();
    client.writer().write_all(&[0x7c]).unwrap();
    client.write_tls(&mut wire).unwrap();
    assert_eq!(
        wire.len(),
        after_close,
        "post-close plaintext must not become another application record"
    );

    server.read_tls(&mut wire.as_slice()).unwrap();
    server.process_new_packets().unwrap();
    assert!(server.reader().read(&mut [0u8; 1]).is_ok());
}

fn selected_server_hello(profile: ClientHelloProfile, suite: u16) -> ClientConnection {
    let provider = if profile == ClientHelloProfile::Golang1_26_8 {
        golang_1_26_8_provider().unwrap()
    } else {
        tls12_legacy_compatibility_provider().unwrap()
    };
    let config = ClientConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])
        .unwrap()
        .with_root_certificates(RootCertStore::empty())
        .with_no_client_auth()
        .with_client_hello_profile(profile);
    let mut client = ClientConnection::new(
        Arc::new(config),
        ServerName::try_from("wire.invalid").unwrap(),
    )
    .unwrap();
    let record = server_hello_record(&mut client, suite);
    client.read_tls(&mut record.as_slice()).unwrap();
    client
}

#[test]
fn golang_does_not_gain_new_suites_and_safari_fake_is_not_real() {
    for suite in [0x009c, 0x009d, 0x002f, 0x0035, 0xc012, 0x000a] {
        let mut client = selected_server_hello(ClientHelloProfile::Golang1_26_8, suite);
        assert_eq!(
            client.process_new_packets().err(),
            Some(Error::PeerMisbehaved(
                PeerMisbehaved::SelectedUnofferedCipherSuite
            ))
        );
    }

    let mut client = selected_server_hello(ClientHelloProfile::Safari26_3, 0xc008);
    assert!(client.process_new_packets().is_err());
}

#[test]
fn bad_record_mac_still_does_not_release_plaintext() {
    let identity = identity(IdentityKind::RsaEncryption);
    let (mut client, mut server) = pair(0xc012, true, "wire.invalid", &identity);
    handshake(&mut client, &mut server).unwrap();
    server.writer().write_all(b"authenticated fixture").unwrap();
    let mut wire = Vec::new();
    server.write_tls(&mut wire).unwrap();
    let last = wire.len() - 1;
    wire[last] ^= 1;
    client.read_tls(&mut wire.as_slice()).unwrap();
    assert_eq!(client.process_new_packets().err(), Some(Error::DecryptError));
    let mut byte = [0u8; 1];
    assert!(client.reader().read(&mut byte).is_err());
    let error = to_server(&mut client, &mut server).unwrap_err();
    assert_eq!(error, Error::AlertReceived(AlertDescription::BadRecordMac));
}
