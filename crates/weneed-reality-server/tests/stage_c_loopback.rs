// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::io::{Cursor, Read};
use std::sync::Arc;
use std::time::{Duration, Instant};

use weneed_reality_server_flight::{
    CancellationToken, FlightLifetime, FlightLimits, UndecidedTargetFlight,
};
use weneed_reality_server::{ShapeAdapterError, rustls_server_handshake_shape};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
use rustls::{ClientConfig, ClientConnection, RootCertStore, ServerConfig, ServerConnection};

const ORDINARY_ROOT: &[u8] = include_bytes!("../../weneed-reality-wire/tests/fixtures/ordinary-root.der");
const ORDINARY_LEAF: &[u8] = include_bytes!("../../weneed-reality-wire/tests/fixtures/ordinary-leaf.der");
const ORDINARY_LEAF_KEY: &[u8] =
    include_bytes!("../../weneed-reality-wire/tests/fixtures/ordinary-leaf-key.pkcs8.der");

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

fn server_config() -> Arc<ServerConfig> {
    Arc::new(
        ServerConfig::builder_with_provider(
            Arc::new(rustls::crypto::aws_lc_rs::default_provider()),
        )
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

fn transfer_client_hello(client: &mut ClientConnection, server: &mut ServerConnection) {
    let mut wire = Vec::new();
    client
        .write_tls(&mut wire)
        .expect("client hello must encode");
    server
        .read_tls(&mut Cursor::new(wire))
        .expect("server must read client hello");
    server
        .process_new_packets()
        .expect("server must process client hello");
}

fn initial_server_flight(server: &mut ServerConnection) -> Vec<u8> {
    let mut wire = Vec::new();
    server
        .write_tls(&mut wire)
        .expect("server flight must encode");
    assert!(!wire.is_empty(), "server must emit an initial flight");
    wire
}

fn feed_server_flight(client: &mut ClientConnection, wire: &[u8]) {
    client
        .read_tls(&mut Cursor::new(wire))
        .expect("client must read server flight");
    client
        .process_new_packets()
        .expect("client must decrypt server flight");
}

fn encoded_application_record_lengths(wire: &[u8]) -> Vec<usize> {
    let mut lengths = Vec::new();
    let mut offset = 0usize;
    while offset < wire.len() {
        assert!(wire.len() - offset >= 5, "truncated record header");
        let payload_len = usize::from(u16::from_be_bytes([wire[offset + 3], wire[offset + 4]]));
        let encoded_len = 5 + payload_len;
        assert!(offset + encoded_len <= wire.len(), "truncated record body");
        if wire[offset] == 23 {
            lengths.push(encoded_len);
        }
        offset += encoded_len;
    }
    lengths
}

fn plaintext_server_prefix(wire: &[u8]) -> Vec<u8> {
    let mut prefix = Vec::new();
    let mut offset = 0usize;
    while offset < wire.len() {
        let payload_len = usize::from(u16::from_be_bytes([wire[offset + 3], wire[offset + 4]]));
        let encoded_len = 5 + payload_len;
        if wire[offset] == 23 {
            break;
        }
        prefix.extend_from_slice(&wire[offset..offset + encoded_len]);
        offset += encoded_len;
    }
    prefix
}

fn observe_target(wire: &[u8]) -> weneed_reality_server_flight::TargetFlightShape {
    let start = Instant::now();
    let limits =
        FlightLimits::new(128 * 1024, 32, 16 * 1024, 4096).expect("test limits must be valid");
    let lifetime = FlightLifetime::new(start + Duration::from_secs(5), CancellationToken::new());
    let mut observer = UndecidedTargetFlight::new(limits, lifetime);
    for (index, byte) in wire.iter().enumerate() {
        observer
            .ingest_at(start + Duration::from_micros(index as u64), &[*byte])
            .expect("one-byte observation must remain valid");
    }
    observer
        .authenticate_at(start + Duration::from_millis(1))
        .expect("complete target flight must authenticate")
        .into_shape()
}

#[test]
fn target_observation_shapes_a_separate_rustls_server_flight() {
    let mut target_client = new_client();
    let mut target_server =
        ServerConnection::new(server_config()).expect("target server must initialize");
    transfer_client_hello(&mut target_client, &mut target_server);
    let target_wire = initial_server_flight(&mut target_server);
    feed_server_flight(&mut target_client, &target_wire);

    let target_shape = observe_target(&target_wire);
    let rustls_shape = rustls_server_handshake_shape(&target_shape)
        .expect("valid target shape must map to Rustls");

    let mut reality_client = new_client();
    let mut reality_server =
        ServerConnection::new(server_config()).expect("Reality server must initialize");
    reality_server
        .set_handshake_flight_shape(rustls_shape)
        .expect("shape must install before ClientHello processing");
    transfer_client_hello(&mut reality_client, &mut reality_server);
    let weneed_reality_wire = initial_server_flight(&mut reality_server);
    feed_server_flight(&mut reality_client, &weneed_reality_wire);

    assert_eq!(
        encoded_application_record_lengths(&weneed_reality_wire),
        encoded_application_record_lengths(&target_wire),
        "only target encrypted record lengths should cross the adapter boundary",
    );
}

#[test]
fn target_prefix_and_live_suffix_fall_back_exactly_once() {
    let mut target_client = new_client();
    let mut target_server =
        ServerConnection::new(server_config()).expect("target server must initialize");
    transfer_client_hello(&mut target_client, &mut target_server);
    let target_wire = initial_server_flight(&mut target_server);

    let split = target_wire.len() / 2;
    let start = Instant::now();
    let limits =
        FlightLimits::new(128 * 1024, 32, 16 * 1024, 4096).expect("test limits must be valid");
    let lifetime = FlightLifetime::new(start + Duration::from_secs(5), CancellationToken::new());
    let mut observer = UndecidedTargetFlight::new(limits, lifetime);
    observer
        .ingest_at(start, &target_wire[..split])
        .expect("retained target prefix must be valid");

    let live = Cursor::new(target_wire[split..].to_vec());
    let mut fallback = observer
        .into_fallback_at(start + Duration::from_millis(1), live)
        .expect("fallback ownership transfer must succeed");
    let mut replayed = Vec::new();
    fallback
        .read_to_end(&mut replayed)
        .expect("fallback stream must be readable");
    assert_eq!(replayed, target_wire);

    let mut after_eof = [0u8; 1];
    assert_eq!(
        fallback.read(&mut after_eof).expect("EOF read must work"),
        0
    );
}

#[test]
fn target_shape_adapter_rejects_partial_and_alert_flights() {
    let mut target_client = new_client();
    let mut target_server =
        ServerConnection::new(server_config()).expect("target server must initialize");
    transfer_client_hello(&mut target_client, &mut target_server);
    let target_wire = initial_server_flight(&mut target_server);

    let plaintext_only = observe_target(&plaintext_server_prefix(&target_wire));
    assert!(matches!(
        rustls_server_handshake_shape(&plaintext_only),
        Err(ShapeAdapterError::InvalidPattern(
            "flight has no encrypted handshake records"
        ))
    ));

    let mut with_alert = target_wire;
    with_alert.extend_from_slice(&[21, 3, 3, 0, 2, 2, 40]);
    let with_alert = observe_target(&with_alert);
    assert!(matches!(
        rustls_server_handshake_shape(&with_alert),
        Err(ShapeAdapterError::InvalidPattern(
            "alert record appears in the observed initial flight"
        ))
    ));
}
