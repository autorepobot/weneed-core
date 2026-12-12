// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Socket-free full TLS state-machine checks, not a replacement for the fixed
//! Go interoperability matrix. All certificates/data are generated test input.
use aws_lc_rs::digest;
use std::io::{self, Read, Write};
use std::sync::Arc;

use rustls::client::{ClientHelloProfile, Resumption};
use rustls::crypto::aws_lc_rs::{cipher_suite, tls12_cbc_compatibility_provider};
use rustls::pki_types::{PrivatePkcs8KeyDer, ServerName};
use rustls::{
    AlertDescription, ClientConfig, ClientConnection, Error, PeerMisbehaved, RootCertStore,
    ServerConfig, ServerConnection,
};

fn pair(bits: usize, trust: bool, name: &'static str) -> (ClientConnection, ServerConnection) {
    let identity = rcgen::generate_simple_self_signed(vec!["wire.invalid".into()]).unwrap();
    let mut roots = RootCertStore::empty();
    if trust {
        roots.add(identity.cert.der().clone()).unwrap();
    }
    let mut client =
        ClientConfig::builder_with_provider(Arc::new(tls12_cbc_compatibility_provider().unwrap()))
            .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
    client.resumption = Resumption::disabled();
    let mut provider = tls12_cbc_compatibility_provider().unwrap();
    let id = if bits == 128 { 0xc009 } else { 0xc00a };
    provider
        .cipher_suites
        .retain(|s| u16::from(s.suite()) == id);
    let server = ServerConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(&[&rustls::version::TLS12])
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![identity.cert.der().clone()],
            PrivatePkcs8KeyDer::from(identity.signing_key.serialize_der()).into(),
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
    for _ in 0..20 {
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
fn wire(server: &mut ServerConnection) -> Vec<u8> {
    let mut bytes = Vec::new();
    while server.wants_write() {
        server.write_tls(&mut bytes).unwrap();
    }
    bytes
}
fn no_plaintext_or_fake_eof(client: &mut ClientConnection) {
    let mut byte = [0u8; 1];
    assert!(
        client.reader().read(&mut byte).is_err(),
        "unauthenticated record became plaintext or clean EOF"
    );
}

fn assert_same_data(observed: &[u8], expected: &[u8]) {
    assert_eq!(observed.len(), expected.len());
    assert_eq!(
        digest::digest(&digest::SHA256, observed).as_ref(),
        digest::digest(&digest::SHA256, expected).as_ref()
    );
}
fn drain(reader: &mut impl Read, out: &mut Vec<u8>) {
    let mut bytes = [0u8; 4096];
    loop {
        match reader.read(&mut bytes) {
            Ok(0) => panic!("application EOF before authenticated close"),
            Ok(n) => out.extend_from_slice(&bytes[..n]),
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
            Err(e) => panic!("original application read error: {e:?}"),
        }
    }
}

#[test]
fn full_tls12_finished_and_multi_record_data_survive_fragmentation_and_coalescing() {
    for bits in [128, 256] {
        let (mut client, mut server) = pair(bits, true, "wire.invalid");
        handshake(&mut client, &mut server).unwrap();
        let expected = if bits == 128 { 0xc009 } else { 0xc00a };
        assert_eq!(
            u16::from(client.negotiated_cipher_suite().unwrap().suite()),
            expected
        );
        let data: Vec<u8> = (0..32769).map(|n| u8::try_from(n % 251).unwrap()).collect();
        server.writer().write_all(&data).unwrap();
        let bytes = wire(&mut server);
        assert!(bytes.len() > data.len());
        // Feed several complete records in one read; then drain authenticated data.
        let mut got = Vec::new();
        let mut input = bytes.as_slice();
        while !input.is_empty() {
            assert!(client.read_tls(&mut input).unwrap() > 0);
            client.process_new_packets().unwrap();
            drain(&mut client.reader(), &mut got);
        }
        assert_same_data(&got, &data);
        client.writer().write_all(&data).unwrap();
        let mut upstream = Vec::new();
        while client.wants_write() {
            client.write_tls(&mut upstream).unwrap();
        }
        let mut echoed = Vec::new();
        for chunk in upstream.chunks(7) {
            server.read_tls(&mut &*chunk).unwrap();
            server.process_new_packets().unwrap();
            drain(&mut server.reader(), &mut echoed);
        }
        assert_same_data(&echoed, &data);
    }
}

#[test]
fn bad_iv_ciphertext_and_padding_all_send_bad_record_mac_without_plaintext() {
    for corruption in [5usize, 21, usize::MAX] {
        let (mut client, mut server) = pair(128, true, "wire.invalid");
        handshake(&mut client, &mut server).unwrap();
        server
            .writer()
            .write_all(b"public authenticated application fixture")
            .unwrap();
        let mut bytes = wire(&mut server);
        let at = if corruption == usize::MAX {
            bytes.len() - 1
        } else {
            corruption
        };
        bytes[at] ^= 1;
        client.read_tls(&mut bytes.as_slice()).unwrap();
        assert_eq!(
            client.process_new_packets().err(),
            Some(Error::DecryptError)
        );
        no_plaintext_or_fake_eof(&mut client);
        assert_eq!(
            to_server(&mut client, &mut server).err(),
            Some(Error::AlertReceived(AlertDescription::BadRecordMac))
        );
    }
}

#[test]
fn authenticated_close_notify_is_eof_but_corrupted_alert_is_not() {
    for corrupt in [false, true] {
        let (mut client, mut server) = pair(256, true, "wire.invalid");
        handshake(&mut client, &mut server).unwrap();
        server.send_close_notify();
        let mut bytes = wire(&mut server);
        assert_eq!(bytes[0], 21);
        if corrupt {
            let at = bytes.len() - 1;
            bytes[at] ^= 1;
        }
        client.read_tls(&mut bytes.as_slice()).unwrap();
        if corrupt {
            assert_eq!(
                client.process_new_packets().err(),
                Some(Error::DecryptError)
            );
            no_plaintext_or_fake_eof(&mut client);
        } else {
            assert!(client.process_new_packets().unwrap().peer_has_closed());
            assert_eq!(client.reader().read(&mut [0u8; 1]).unwrap(), 0);
        }
    }
}

#[test]
fn truncated_record_and_transport_eof_do_not_forge_tls_close_notify() {
    let (mut client, mut server) = pair(128, true, "wire.invalid");
    handshake(&mut client, &mut server).unwrap();
    server
        .writer()
        .write_all(b"bounded partial record")
        .unwrap();
    let mut bytes = wire(&mut server);
    bytes.truncate(bytes.len() - 3);
    client.read_tls(&mut bytes.as_slice()).unwrap();
    assert!(!client.process_new_packets().unwrap().peer_has_closed());
    assert_eq!(client.read_tls(&mut io::empty()).unwrap(), 0);
    let mut byte = [0u8; 1];
    assert_eq!(
        client.reader().read(&mut byte).unwrap_err().kind(),
        io::ErrorKind::UnexpectedEof
    );
}

#[test]
fn cbc_does_not_bypass_certificate_identity_or_trust_validation() {
    for (trust, name) in [(false, "wire.invalid"), (true, "wrong.invalid")] {
        let (mut client, mut server) = pair(128, trust, name);
        let error = handshake(&mut client, &mut server).unwrap_err();
        assert!(
            matches!(error, Error::InvalidCertificate(_)),
            "original certificate failure retained: {error:?}"
        );
    }
}

#[test]
fn chrome_still_rejects_unadvertised_ecdsa_cbc_even_with_a_capable_provider() {
    let config =
        ClientConfig::builder_with_provider(Arc::new(tls12_cbc_compatibility_provider().unwrap()))
            .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])
            .unwrap()
            .with_root_certificates(RootCertStore::empty())
            .with_no_client_auth()
            .with_client_hello_profile(ClientHelloProfile::Chrome133);
    let mut client = ClientConnection::new(
        Arc::new(config),
        ServerName::try_from("wire.invalid").unwrap(),
    )
    .unwrap();
    let mut first = Vec::new();
    while client.wants_write() {
        client.write_tls(&mut first).unwrap();
    }
    let sid = &first[44..44 + usize::from(first[43])];
    let mut body = vec![3, 3];
    body.extend_from_slice(&[9u8; 32]);
    body.push(u8::try_from(sid.len()).unwrap());
    body.extend_from_slice(sid);
    body.extend_from_slice(
        &u16::from(cipher_suite::TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA.suite()).to_be_bytes(),
    );
    body.extend_from_slice(&[0, 0, 0]);
    let len = u32::try_from(body.len()).unwrap();
    let mut hs = vec![2];
    hs.extend_from_slice(&len.to_be_bytes()[1..]);
    hs.extend_from_slice(&body);
    let mut record = vec![22, 3, 3];
    record.extend_from_slice(&u16::try_from(hs.len()).unwrap().to_be_bytes());
    record.extend_from_slice(&hs);
    client.read_tls(&mut record.as_slice()).unwrap();
    assert_eq!(
        client.process_new_packets().err(),
        Some(Error::PeerMisbehaved(
            PeerMisbehaved::SelectedUnofferedCipherSuite
        ))
    );
}
