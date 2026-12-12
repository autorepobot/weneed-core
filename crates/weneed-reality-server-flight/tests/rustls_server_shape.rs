// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::io::Cursor;
use std::sync::Arc;

use rustls::crypto::aws_lc_rs::kx_group;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
use rustls::server::ServerHandshakeFlightShape;
use rustls::{ClientConfig, ClientConnection, RootCertStore, ServerConfig, ServerConnection};

const ORDINARY_ROOT: &[u8] = include_bytes!("../../weneed-reality-wire/tests/fixtures/ordinary-root.der");
const ORDINARY_LEAF: &[u8] = include_bytes!("../../weneed-reality-wire/tests/fixtures/ordinary-leaf.der");
const ORDINARY_LEAF_KEY: &[u8] =
    include_bytes!("../../weneed-reality-wire/tests/fixtures/ordinary-leaf-key.pkcs8.der");
const SHAPED_RECORD_LENGTHS: [usize; 3] = [1024, 2048, 4096];

fn client_config() -> Arc<ClientConfig> {
    let mut roots = RootCertStore::empty();
    roots
        .add(CertificateDer::from(ORDINARY_ROOT))
        .expect("fixture root must parse");
    Arc::new(
        ClientConfig::builder_with_provider(
            Arc::new(rustls::crypto::aws_lc_rs::default_provider()),
        )
        .with_protocol_versions(&[&rustls::version::TLS13])
        .expect("TLS 1.3 must be available")
        .with_root_certificates(roots)
        .with_no_client_auth(),
    )
}

fn server_config(force_hrr: bool) -> Arc<ServerConfig> {
    let mut provider = rustls::crypto::aws_lc_rs::default_provider();
    if force_hrr {
        provider.kx_groups = vec![kx_group::SECP256R1];
    }
    Arc::new(
        ServerConfig::builder_with_provider(Arc::new(provider))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .expect("TLS 1.3 must be available")
            .with_no_client_auth()
            .with_single_cert(
                vec![CertificateDer::from(ORDINARY_LEAF)],
                PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(ORDINARY_LEAF_KEY.to_vec())),
            )
            .expect("fixture certificate and key must match"),
    )
}

fn new_client() -> ClientConnection {
    ClientConnection::new(
        client_config(),
        ServerName::try_from("www.microsoft.com")
            .expect("fixture server name must be valid")
            .to_owned(),
    )
    .expect("client must initialize")
}

fn encoded_record_lengths_of_type(wire: &[u8], content_type: u8) -> Vec<usize> {
    let mut lengths = Vec::new();
    let mut offset = 0usize;
    while offset < wire.len() {
        assert!(wire.len() - offset >= 5, "truncated TLS record header");
        let payload_len = usize::from(u16::from_be_bytes([wire[offset + 3], wire[offset + 4]]));
        let encoded_len = 5 + payload_len;
        assert!(
            offset + encoded_len <= wire.len(),
            "truncated TLS record payload"
        );
        if wire[offset] == content_type {
            lengths.push(encoded_len);
        }
        offset += encoded_len;
    }
    lengths
}

fn read_all_client_tls(client: &mut ClientConnection, wire: Vec<u8>) {
    let expected = wire.len() as u64;
    let mut cursor = Cursor::new(wire);
    while cursor.position() < expected {
        let read = client.read_tls(&mut cursor).expect("client read must work");
        assert!(read > 0, "client read stopped before consuming the wire");
    }
}

fn read_all_server_tls(server: &mut ServerConnection, wire: Vec<u8>) {
    let expected = wire.len() as u64;
    let mut cursor = Cursor::new(wire);
    while cursor.position() < expected {
        let read = server.read_tls(&mut cursor).expect("server read must work");
        assert!(read > 0, "server read stopped before consuming the wire");
    }
}

fn drive_handshake(force_hrr: bool, shaped: bool) -> Vec<usize> {
    let mut client = new_client();
    let mut server =
        ServerConnection::new(server_config(force_hrr)).expect("server must initialize");
    if shaped {
        server
            .set_handshake_flight_shape(
                ServerHandshakeFlightShape::new(SHAPED_RECORD_LENGTHS.to_vec())
                    .expect("shape must be valid"),
            )
            .expect("shape must install before handshake processing");
    }

    let mut encrypted_record_lengths = Vec::new();
    for _ in 0..20 {
        let mut progressed = false;
        if client.wants_write() {
            let mut wire = Vec::new();
            client.write_tls(&mut wire).expect("client write must work");
            progressed |= !wire.is_empty();
            read_all_server_tls(&mut server, wire);
            server
                .process_new_packets()
                .expect("server handshake processing must work");
        }
        if server.wants_write() {
            let mut wire = Vec::new();
            server.write_tls(&mut wire).expect("server write must work");
            progressed |= !wire.is_empty();
            if client.is_handshaking() {
                encrypted_record_lengths.extend(encoded_record_lengths_of_type(&wire, 23));
            }
            read_all_client_tls(&mut client, wire);
            client
                .process_new_packets()
                .expect("client handshake processing must work");
        }
        if !client.is_handshaking() && !server.is_handshaking() {
            return encrypted_record_lengths;
        }
        assert!(
            progressed,
            "handshake stopped making progress: client_handshaking={}, server_handshaking={}, client_wants_write={}, server_wants_write={}",
            client.is_handshaking(),
            server.is_handshaking(),
            client.wants_write(),
            server.wants_write(),
        );
    }
    panic!("handshake exceeded bounded test loop");
}

#[test]
fn shaped_server_flight_has_exact_record_lengths_and_decrypts() {
    assert_eq!(drive_handshake(false, true), SHAPED_RECORD_LENGTHS.to_vec());
}

#[test]
fn shaped_server_flight_survives_hello_retry_request() {
    assert_eq!(drive_handshake(true, true), SHAPED_RECORD_LENGTHS.to_vec());
}

#[test]
fn shape_is_default_off() {
    let lengths = drive_handshake(false, false);
    assert_ne!(lengths, SHAPED_RECORD_LENGTHS);
    assert_ne!(lengths, Vec::<usize>::new());
}

#[test]
fn insufficient_shape_fails_before_any_encrypted_flight_is_queued() {
    let mut client = new_client();
    let mut server = ServerConnection::new(server_config(false)).expect("server must initialize");
    server
        .set_handshake_flight_shape(
            ServerHandshakeFlightShape::new(vec![23]).expect("static shape must be valid"),
        )
        .expect("shape must install");

    let mut client_hello = Vec::new();
    client
        .write_tls(&mut client_hello)
        .expect("client hello must encode");
    server
        .read_tls(&mut Cursor::new(client_hello))
        .expect("server must buffer client hello");
    let error = server
        .process_new_packets()
        .expect_err("one plaintext byte cannot contain the server flight");
    assert!(
        error
            .to_string()
            .contains("cannot contain the server handshake flight")
    );

    let mut queued = Vec::new();
    server
        .write_tls(&mut queued)
        .expect("already queued plaintext records remain writable");
    assert_eq!(encoded_record_lengths_of_type(&queued, 23), Vec::<usize>::new());
}

#[test]
fn shape_has_bounded_static_validation() {
    assert!(ServerHandshakeFlightShape::new(Vec::new()).is_err());
    assert!(ServerHandshakeFlightShape::new(vec![22]).is_err());
    assert!(ServerHandshakeFlightShape::new(vec![16_646]).is_err());
    assert!(ServerHandshakeFlightShape::new(vec![1024; 33]).is_err());
}

#[test]
fn shape_cannot_be_replaced_or_installed_after_processing() {
    let shape = || {
        ServerHandshakeFlightShape::new(SHAPED_RECORD_LENGTHS.to_vec())
            .expect("shape must be valid")
    };
    let mut server = ServerConnection::new(server_config(false)).expect("server must initialize");
    server
        .set_handshake_flight_shape(shape())
        .expect("first shape must install");
    assert!(server.set_handshake_flight_shape(shape()).is_err());

    let mut client = new_client();
    let mut client_hello = Vec::new();
    client
        .write_tls(&mut client_hello)
        .expect("client hello must encode");
    server
        .read_tls(&mut Cursor::new(client_hello))
        .expect("server must buffer client hello");
    server
        .process_new_packets()
        .expect("server must process client hello");
    assert!(server.set_handshake_flight_shape(shape()).is_err());
}
