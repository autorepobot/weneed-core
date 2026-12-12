// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::io::Cursor;
use std::sync::{Arc, Mutex};

use rustls::client::ClientHandshakeObserver;
use rustls::crypto::aws_lc_rs::kx_group;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
use rustls::{
    ClientConfig, ClientConnection, Error, RootCertStore, ServerConfig, ServerConnection,
};

const ORDINARY_ROOT: &[u8] = include_bytes!("fixtures/ordinary-root.der");
const ORDINARY_LEAF: &[u8] = include_bytes!("fixtures/ordinary-leaf.der");
const ORDINARY_LEAF_KEY: &[u8] = include_bytes!("fixtures/ordinary-leaf-key.pkcs8.der");
const HELLO_RETRY_REQUEST_RANDOM: [u8; 32] = [
    0xcf, 0x21, 0xad, 0x74, 0xe5, 0x9a, 0x61, 0x11, 0xbe, 0x1d, 0x8c, 0x02, 0x1e, 0x65, 0xb8, 0x91,
    0xc2, 0xa2, 0x11, 0x16, 0x7a, 0xbb, 0x8c, 0x5e, 0x07, 0x9e, 0x09, 0xe2, 0xc8, 0xa8, 0x33, 0x9c,
];

#[derive(Debug, Default)]
struct RecordingObserver {
    client_hellos: Mutex<Vec<Vec<u8>>>,
    server_hellos: Mutex<Vec<Vec<u8>>>,
}

impl RecordingObserver {
    fn client_hellos(&self) -> Vec<Vec<u8>> {
        self.client_hellos.lock().unwrap().clone()
    }

    fn server_hellos(&self) -> Vec<Vec<u8>> {
        self.server_hellos.lock().unwrap().clone()
    }
}

impl ClientHandshakeObserver for RecordingObserver {
    fn observe_client_hello(&self, encoded: &[u8]) -> Result<(), Error> {
        self.client_hellos.lock().unwrap().push(encoded.to_vec());
        Ok(())
    }

    fn observe_server_hello(&self, encoded: &[u8]) -> Result<(), Error> {
        self.server_hellos.lock().unwrap().push(encoded.to_vec());
        Ok(())
    }
}

fn client_config(observer: Arc<RecordingObserver>) -> Arc<ClientConfig> {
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
        .with_no_client_auth()
        .with_client_handshake_observer(observer),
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

fn drive_handshake(force_hrr: bool) -> Arc<RecordingObserver> {
    let observer = Arc::new(RecordingObserver::default());
    let server_name = ServerName::try_from("www.microsoft.com")
        .expect("fixture server name must be valid")
        .to_owned();
    let mut client = ClientConnection::new(client_config(Arc::clone(&observer)), server_name)
        .expect("client must initialize");
    let mut server =
        ServerConnection::new(server_config(force_hrr)).expect("server must initialize");

    for _ in 0..16 {
        let mut progressed = false;
        if client.wants_write() {
            let mut wire = Vec::new();
            client.write_tls(&mut wire).expect("client write must work");
            progressed |= !wire.is_empty();
            server
                .read_tls(&mut Cursor::new(wire))
                .expect("server read must work");
            server
                .process_new_packets()
                .expect("server handshake processing must work");
        }
        if server.wants_write() {
            let mut wire = Vec::new();
            server.write_tls(&mut wire).expect("server write must work");
            progressed |= !wire.is_empty();
            client
                .read_tls(&mut Cursor::new(wire))
                .expect("client read must work");
            client
                .process_new_packets()
                .expect("client handshake processing must work");
        }
        if !client.is_handshaking() && !server.is_handshaking() {
            return observer;
        }
        assert!(progressed, "handshake stopped making progress");
    }
    panic!("handshake exceeded bounded test loop");
}

fn assert_final_hello_types(observer: &RecordingObserver, expected_client_hellos: usize) {
    let client_hellos = observer.client_hellos();
    let server_hellos = observer.server_hellos();
    assert_eq!(client_hellos.len(), expected_client_hellos);
    assert_eq!(server_hellos.len(), 1);
    assert!(client_hellos.iter().all(|hello| hello.first() == Some(&1)));
    assert_eq!(server_hellos[0].first(), Some(&2));
    assert_ne!(&server_hellos[0][6..38], HELLO_RETRY_REQUEST_RANDOM);
}

#[test]
fn observes_one_client_and_server_hello_without_retry() {
    let observer = drive_handshake(false);
    assert_final_hello_types(&observer, 1);
}

#[test]
fn observes_both_client_hellos_but_not_hello_retry_request() {
    let observer = drive_handshake(true);
    assert_final_hello_types(&observer, 2);
    let client_hellos = observer.client_hellos();
    assert_ne!(client_hellos[0], client_hellos[1]);
}
