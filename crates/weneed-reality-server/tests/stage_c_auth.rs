// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::io::{Cursor, Read, Write};
use std::sync::Arc;
use std::time::Duration;

use weneed_reality_server::{
    ClientHelloAccumulator, ClientHelloError, ClientHelloProgress, RealityCertificateTemplate,
    RealityServerAuthenticator, RealityServerPolicy,
};
use weneed_reality_wire::{
    RealityCertificateVerification, RealityClientAuth, UnixTimeError, UnixTimeSource,
};
use rustls::client::danger::ServerCertVerifier;
use rustls::client::{ClientHelloProfile, WebPkiServerVerifier};
use rustls::pki_types::{CertificateDer, ServerName};
use rustls::sign::SingleCertAndKey;
use rustls::{
    ClientConfig, ClientConnection, Error, PeerIncompatible, RootCertStore, ServerConfig,
    ServerConnection,
};

const ORDINARY_ROOT: &[u8] = include_bytes!("../../weneed-reality-wire/tests/fixtures/ordinary-root.der");
const REALITY_CERTIFICATE: &[u8] =
    include_bytes!("../../weneed-reality-wire/tests/fixtures/reality-ed25519.der");
const REALITY_PRIVATE_KEY: &[u8] =
    include_bytes!("../../weneed-reality-wire/tests/fixtures/reality-ed25519-key.pkcs8.der");
const SERVER_PRIVATE_KEY: [u8; 32] = [
    0x10, 0x32, 0x54, 0x76, 0x98, 0xba, 0xdc, 0xfe, 0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef,
    0xfe, 0xdc, 0xba, 0x98, 0x76, 0x54, 0x32, 0x10, 0x0f, 0x1e, 0x2d, 0x3c, 0x4b, 0x5a, 0x69, 0x78,
];
const SHORT_ID: [u8; 8] = [0x10, 0x20, 0x30, 0x40, 0x50, 0x60, 0x70, 0x80];
const CLIENT_VERSION: [u8; 3] = [26, 6, 27];
const TIMESTAMP: u64 = 1_751_234_567;

fn server_time() -> Duration {
    Duration::from_secs(TIMESTAMP)
}

fn server_policy(short_ids: Vec<[u8; 8]>) -> RealityServerPolicy {
    RealityServerPolicy::new(vec!["www.microsoft.com".to_owned()], short_ids)
}

#[derive(Debug)]
struct FixedTime;

impl UnixTimeSource for FixedTime {
    fn unix_seconds(&self) -> Result<u64, UnixTimeError> {
        Ok(TIMESTAMP)
    }
}

fn fallback_verifier() -> Arc<dyn ServerCertVerifier> {
    let mut roots = RootCertStore::empty();
    roots
        .add(CertificateDer::from(ORDINARY_ROOT))
        .expect("fixture root must parse");
    WebPkiServerVerifier::builder_with_provider(
        Arc::new(roots),
        Arc::new(rustls::crypto::aws_lc_rs::default_provider()),
    )
    .build()
    .expect("fixture verifier must build")
}

fn new_reality_client() -> (ClientConnection, RealityClientAuth) {
    let authenticator =
        RealityServerAuthenticator::new(&SERVER_PRIVATE_KEY, server_policy(vec![SHORT_ID]))
            .expect("server fixture key must parse");
    let client_auth = RealityClientAuth::with_time_source(
        CLIENT_VERSION,
        authenticator.public_key(),
        &SHORT_ID,
        Arc::new(FixedTime),
        fallback_verifier(),
    )
    .expect("client auth must build");
    let config = ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_protocol_versions(&[&rustls::version::TLS13])
    .expect("TLS 1.3 must be available")
    .dangerous()
    .with_custom_certificate_verifier(client_auth.certificate_verifier())
    .with_no_client_auth()
    .with_client_hello_session_id_provider(client_auth.session_id_provider());
    let client = ClientConnection::new(
        Arc::new(config),
        ServerName::try_from("www.microsoft.com")
            .expect("fixture name must parse")
            .to_owned(),
    )
    .expect("client must initialize");
    (client, client_auth)
}

fn new_profiled_reality_client() -> (ClientConnection, RealityClientAuth) {
    let authenticator =
        RealityServerAuthenticator::new(&SERVER_PRIVATE_KEY, server_policy(vec![SHORT_ID]))
            .expect("server fixture key must parse");
    let client_auth = RealityClientAuth::with_time_source(
        CLIENT_VERSION,
        authenticator.public_key(),
        &SHORT_ID,
        Arc::new(FixedTime),
        fallback_verifier(),
    )
    .expect("client auth must build");
    let config = ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])
    .expect("Chrome133 protocol versions must be available")
    .dangerous()
    .with_custom_certificate_verifier(client_auth.certificate_verifier())
    .with_no_client_auth()
    .with_client_hello_profile(ClientHelloProfile::Chrome133)
    .with_client_hello_session_id_provider(client_auth.session_id_provider());
    let client = ClientConnection::new(
        Arc::new(config),
        ServerName::try_from("www.microsoft.com")
            .expect("fixture name must parse")
            .to_owned(),
    )
    .expect("profiled client must initialize");
    (client, client_auth)
}

fn new_golang_reality_client() -> (ClientConnection, RealityClientAuth) {
    let authenticator =
        RealityServerAuthenticator::new(&SERVER_PRIVATE_KEY, server_policy(vec![SHORT_ID]))
            .unwrap();
    let client_auth = RealityClientAuth::with_time_source(
        CLIENT_VERSION,
        authenticator.public_key(),
        &SHORT_ID,
        Arc::new(FixedTime),
        fallback_verifier(),
    )
    .unwrap();
    let config = ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::golang_1_26_8_provider().unwrap(),
    ))
    .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])
    .unwrap()
    .dangerous()
    .with_custom_certificate_verifier(client_auth.certificate_verifier())
    .with_no_client_auth()
    .with_client_hello_profile(ClientHelloProfile::Golang1_26_8)
    .with_client_hello_session_id_provider(client_auth.session_id_provider());
    (
        ClientConnection::new(
            Arc::new(config),
            ServerName::try_from("www.microsoft.com").unwrap(),
        )
        .unwrap(),
        client_auth,
    )
}

#[test]
fn golang_profile_authenticates_and_completes_real_reality_tls_in_memory() {
    let (mut client, auth) = new_golang_reality_client();
    let (parsed, retained) = parse_wire(&client_hello_wire(&mut client));
    let mut server =
        complete_handshake(&mut client, authenticated_server_config(&parsed), retained);
    assert!(!client.is_handshaking() && !server.is_handshaking());
    assert_eq!(
        auth.verification_outcome(),
        RealityCertificateVerification::RealityAuthenticated
    );
    client.writer().write_all(b"go authenticated data").unwrap();
    let mut data = Vec::new();
    client.write_tls(&mut data).unwrap();
    server.read_tls(&mut data.as_slice()).unwrap();
    server.process_new_packets().unwrap();
    let mut got = [0; 21];
    server.reader().read_exact(&mut got).unwrap();
    assert_eq!(&got, b"go authenticated data");
}

#[test]
fn golang_profile_reality_rejects_key_short_id_version_time_and_aad_changes() {
    let (mut client, _) = new_golang_reality_client();
    let wire = client_hello_wire(&mut client);
    let (parsed, _) = parse_wire(&wire);
    let policies = [
        server_policy(vec![[0; 8]]),
        server_policy(vec![SHORT_ID]).with_client_version_range(Some([26, 6, 28]), None),
        server_policy(vec![SHORT_ID]).with_maximum_time_difference(Some(Duration::from_secs(1))),
        RealityServerPolicy::new(vec!["wrong.example".into()], vec![SHORT_ID]),
    ];
    for (index, policy) in policies.into_iter().enumerate() {
        let server = RealityServerAuthenticator::new(&SERVER_PRIVATE_KEY, policy).unwrap();
        let now = if index == 2 {
            server_time() + Duration::from_secs(2)
        } else {
            server_time()
        };
        assert!(server.authenticate_at(&parsed, now).unwrap().is_none());
    }
    let other =
        RealityServerAuthenticator::new(&[0x71; 32], server_policy(vec![SHORT_ID])).unwrap();
    assert!(
        other
            .authenticate_at(&parsed, server_time())
            .unwrap()
            .is_none()
    );
    let server =
        RealityServerAuthenticator::new(&SERVER_PRIVATE_KEY, server_policy(vec![SHORT_ID]))
            .unwrap();
    for offset in [11_usize, 44, 45] {
        let mut tampered = wire.clone();
        tampered[offset] ^= 1;
        let (tampered, _) = parse_wire(&tampered);
        assert!(
            server
                .authenticate_at(&tampered, server_time())
                .unwrap()
                .is_none()
        );
    }
}

fn client_hello_wire(client: &mut ClientConnection) -> Vec<u8> {
    let mut wire = Vec::new();
    client
        .write_tls(&mut wire)
        .expect("ClientHello must encode");
    assert_ne!(wire, Vec::<u8>::new());
    wire
}

fn parse_wire(wire: &[u8]) -> (weneed_reality_server::ParsedClientHello, Vec<u8>) {
    let mut accumulator = ClientHelloAccumulator::new(64 * 1024, 32 * 1024).unwrap();
    assert_eq!(
        accumulator.push(wire).unwrap(),
        ClientHelloProgress::Complete
    );
    accumulator.into_parts().unwrap()
}

fn authenticated_server_config(
    parsed: &weneed_reality_server::ParsedClientHello,
) -> Arc<ServerConfig> {
    let template =
        RealityCertificateTemplate::new(REALITY_CERTIFICATE.to_vec(), REALITY_PRIVATE_KEY.to_vec())
            .unwrap();
    authenticated_server_config_with_template(parsed, &template)
}

fn authenticated_server_config_with_template(
    parsed: &weneed_reality_server::ParsedClientHello,
    template: &RealityCertificateTemplate,
) -> Arc<ServerConfig> {
    let authenticator =
        RealityServerAuthenticator::new(&SERVER_PRIVATE_KEY, server_policy(vec![SHORT_ID]))
            .unwrap();
    let authenticated = authenticator
        .authenticate_at(parsed, server_time())
        .unwrap()
        .expect("credential must authenticate");
    let material = template.material_for(&authenticated);
    Arc::new(
        ServerConfig::builder_with_provider(
            Arc::new(rustls::crypto::aws_lc_rs::default_provider()),
        )
        .with_protocol_versions(&[&rustls::version::TLS13])
        .expect("TLS 1.3 must be available")
        .with_no_client_auth()
        .with_cert_resolver(Arc::new(SingleCertAndKey::from(
            material.into_certified_key(),
        ))),
    )
}

fn complete_handshake(
    client: &mut ClientConnection,
    server_config: Arc<ServerConfig>,
    retained_client_hello: Vec<u8>,
) -> ServerConnection {
    let mut server = ServerConnection::new(server_config).unwrap();
    server
        .read_tls(&mut Cursor::new(retained_client_hello))
        .unwrap();
    server.process_new_packets().unwrap();

    let mut server_wire = Vec::new();
    server.write_tls(&mut server_wire).unwrap();
    client.read_tls(&mut Cursor::new(server_wire)).unwrap();
    client.process_new_packets().unwrap();

    let mut client_finished = Vec::new();
    client.write_tls(&mut client_finished).unwrap();
    server.read_tls(&mut Cursor::new(client_finished)).unwrap();
    server.process_new_packets().unwrap();
    server
}

#[test]
fn certificate_template_reuses_one_parsed_signing_key() {
    let (mut client, _client_auth) = new_reality_client();
    let (parsed, _) = parse_wire(&client_hello_wire(&mut client));
    let authenticator =
        RealityServerAuthenticator::new(&SERVER_PRIVATE_KEY, server_policy(vec![SHORT_ID]))
            .unwrap();
    let authenticated = authenticator
        .authenticate_at(&parsed, server_time())
        .unwrap()
        .expect("credential must authenticate");
    let template =
        RealityCertificateTemplate::new(REALITY_CERTIFICATE.to_vec(), REALITY_PRIVATE_KEY.to_vec())
            .unwrap();

    let first = template.material_for(&authenticated).into_certified_key();
    let second = template.material_for(&authenticated).into_certified_key();

    assert!(Arc::ptr_eq(&first.key, &second.key));
    assert_eq!(first.cert, second.cert);
}

#[test]
fn one_byte_fragmentation_authenticates_without_losing_exact_wire() {
    let (mut client, _client_auth) = new_reality_client();
    let wire = client_hello_wire(&mut client);
    let mut accumulator = ClientHelloAccumulator::new(64 * 1024, 32 * 1024).unwrap();
    let mut complete_at = None;
    for (index, byte) in wire.iter().enumerate() {
        let progress = accumulator.push(&[*byte]).unwrap();
        if progress == ClientHelloProgress::Complete {
            complete_at = Some(index + 1);
            break;
        }
    }
    assert_eq!(complete_at, Some(wire.len()));
    let (parsed, retained) = accumulator.into_parts().unwrap();
    assert_eq!(retained, wire);
    assert_eq!(parsed.server_name(), "www.microsoft.com");
    assert_eq!(&parsed.canonical_aad()[39..71], &[0; 32]);

    let authenticator = RealityServerAuthenticator::new(
        &SERVER_PRIVATE_KEY,
        server_policy(vec![SHORT_ID])
            .with_client_version_range(Some(CLIENT_VERSION), Some(CLIENT_VERSION))
            .with_maximum_time_difference(Some(Duration::ZERO)),
    )
    .unwrap();
    let authenticated = authenticator
        .authenticate_at(&parsed, server_time())
        .unwrap()
        .expect("matching Reality credential must authenticate");
    assert_eq!(authenticated.client_version(), CLIENT_VERSION);
    assert_eq!(authenticated.timestamp(), u32::try_from(TIMESTAMP).unwrap());
    assert_eq!(authenticated.short_id(), SHORT_ID);
}

#[test]
fn coalesced_overread_is_retained_but_not_authenticated_as_client_hello() {
    let (mut client, _client_auth) = new_reality_client();
    let mut wire = client_hello_wire(&mut client);
    let client_hello_len = wire.len();
    let suffix = [23, 3, 3, 0, 1, 0xaa];
    wire.extend_from_slice(&suffix);
    let (parsed, retained) = parse_wire(&wire);
    assert_eq!(retained, wire);
    assert!(parsed.encoded().len() < retained.len());
    assert_eq!(&retained[client_hello_len..], &suffix);
}

#[test]
fn credential_and_policy_rejections_share_the_normal_fallback_result() {
    let (mut client, _client_auth) = new_reality_client();
    let wire = client_hello_wire(&mut client);
    let (parsed, _) = parse_wire(&wire);

    let wrong_server_name = RealityServerAuthenticator::new(
        &SERVER_PRIVATE_KEY,
        RealityServerPolicy::new(vec!["example.com".to_owned()], vec![SHORT_ID]),
    )
    .unwrap();
    assert!(
        wrong_server_name
            .authenticate_at(&parsed, server_time())
            .unwrap()
            .is_none()
    );

    let wrong_short_id =
        RealityServerAuthenticator::new(&SERVER_PRIVATE_KEY, server_policy(vec![[0x55; 8]]))
            .unwrap();
    assert!(
        wrong_short_id
            .authenticate_at(&parsed, server_time())
            .unwrap()
            .is_none()
    );

    let stale = RealityServerAuthenticator::new(
        &SERVER_PRIVATE_KEY,
        server_policy(vec![SHORT_ID])
            .with_maximum_time_difference(Some(Duration::from_millis(1_500))),
    )
    .unwrap();
    assert!(
        stale
            .authenticate_at(&parsed, server_time() + Duration::from_millis(1_499))
            .unwrap()
            .is_some()
    );
    assert!(
        stale
            .authenticate_at(&parsed, server_time() + Duration::from_millis(1_500))
            .unwrap()
            .is_some()
    );
    assert!(
        stale
            .authenticate_at(&parsed, server_time() + Duration::from_millis(1_501))
            .unwrap()
            .is_none()
    );

    let wrong_version = RealityServerAuthenticator::new(
        &SERVER_PRIVATE_KEY,
        server_policy(vec![SHORT_ID]).with_client_version_range(Some([26, 6, 28]), None),
    )
    .unwrap();
    assert!(
        wrong_version
            .authenticate_at(&parsed, server_time())
            .unwrap()
            .is_none()
    );

    let mut corrupted = wire;
    corrupted[70] ^= 1;
    let (corrupted, _) = parse_wire(&corrupted);
    let normal =
        RealityServerAuthenticator::new(&SERVER_PRIVATE_KEY, server_policy(vec![SHORT_ID]))
            .unwrap();
    assert!(
        normal
            .authenticate_at(&corrupted, server_time())
            .unwrap()
            .is_none()
    );
}

#[test]
fn exact_limits_and_post_completion_input_fail_closed() {
    let (mut client, _client_auth) = new_reality_client();
    let wire = client_hello_wire(&mut client);
    let mut too_small = ClientHelloAccumulator::new(wire.len() - 1, wire.len() - 1).unwrap();
    assert!(matches!(
        too_small.push(&wire),
        Err(ClientHelloError::LimitExceeded { .. })
    ));

    let mut complete = ClientHelloAccumulator::new(wire.len(), wire.len()).unwrap();
    assert_eq!(complete.push(&wire).unwrap(), ClientHelloProgress::Complete);
    assert_eq!(complete.push(&[]), Err(ClientHelloError::AlreadyComplete));
}

#[test]
fn malformed_and_truncated_client_hello_fail_before_authentication() {
    let (mut client, _) = new_reality_client();
    let wire = client_hello_wire(&mut client);

    let mut wrong_record_type = wire.clone();
    wrong_record_type[0] = 23;
    let mut accumulator = ClientHelloAccumulator::new(64 * 1024, 32 * 1024).unwrap();
    assert!(matches!(
        accumulator.push(&wrong_record_type),
        Err(ClientHelloError::InvalidRecord(_))
    ));

    let mut wrong_handshake_type = wire.clone();
    wrong_handshake_type[5] = 2;
    let mut accumulator = ClientHelloAccumulator::new(64 * 1024, 32 * 1024).unwrap();
    assert!(matches!(
        accumulator.push(&wrong_handshake_type),
        Err(ClientHelloError::InvalidClientHello(_))
    ));

    let mut truncated = ClientHelloAccumulator::new(64 * 1024, 32 * 1024).unwrap();
    assert_eq!(
        truncated.push(&wire[..wire.len() - 1]).unwrap(),
        ClientHelloProgress::NeedMore
    );
    assert!(matches!(
        truncated.into_parts(),
        Err(ClientHelloError::InvalidClientHello(_))
    ));
}

#[test]
fn authenticated_material_completes_a_real_rustls_handshake() {
    let (mut client, client_auth) = new_reality_client();
    let wire = client_hello_wire(&mut client);
    let (parsed, retained) = parse_wire(&wire);
    let server_config = authenticated_server_config(&parsed);
    let mut server = ServerConnection::new(server_config).unwrap();
    server.read_tls(&mut Cursor::new(retained)).unwrap();
    server.process_new_packets().unwrap();

    let mut server_wire = Vec::new();
    server.write_tls(&mut server_wire).unwrap();
    client.read_tls(&mut Cursor::new(server_wire)).unwrap();
    client.process_new_packets().unwrap();

    let mut client_finished = Vec::new();
    client.write_tls(&mut client_finished).unwrap();
    server.read_tls(&mut Cursor::new(client_finished)).unwrap();
    server.process_new_packets().unwrap();

    assert!(!client.is_handshaking());
    assert!(!server.is_handshaking());
    assert_eq!(
        client_auth.verification_outcome(),
        RealityCertificateVerification::RealityAuthenticated
    );
}

#[test]
fn generated_ephemeral_template_completes_a_reality_handshake() {
    let (mut client, client_auth) = new_reality_client();
    let wire = client_hello_wire(&mut client);
    let (parsed, retained) = parse_wire(&wire);
    let template = RealityCertificateTemplate::generate().unwrap();
    let config = authenticated_server_config_with_template(&parsed, &template);
    let server = complete_handshake(&mut client, config, retained);

    assert!(!client.is_handshaking());
    assert!(!server.is_handshaking());
    assert_eq!(
        client_auth.verification_outcome(),
        RealityCertificateVerification::RealityAuthenticated
    );
}

#[test]
fn chrome_profile_requires_explicit_reality_ed25519_compatibility() {
    let (mut default_client, _) = new_profiled_reality_client();
    let default_wire = client_hello_wire(&mut default_client);
    let (default_parsed, default_retained) = parse_wire(&default_wire);
    let default_config = authenticated_server_config(&default_parsed);
    let mut default_server = ServerConnection::new(default_config).unwrap();
    default_server
        .read_tls(&mut Cursor::new(default_retained))
        .unwrap();
    assert_eq!(
        default_server.process_new_packets().unwrap_err(),
        Error::PeerIncompatible(PeerIncompatible::NoSignatureSchemesInCommon)
    );

    let (mut client, client_auth) = new_profiled_reality_client();
    let wire = client_hello_wire(&mut client);
    let (parsed, retained) = parse_wire(&wire);
    let server_config = authenticated_server_config(&parsed);
    let mut server = ServerConnection::new(server_config).unwrap();
    server
        .enable_reality_ed25519_signature_compatibility()
        .unwrap();
    assert!(
        server
            .enable_reality_ed25519_signature_compatibility()
            .is_err()
    );
    server.read_tls(&mut Cursor::new(retained)).unwrap();
    server.process_new_packets().unwrap();

    let mut server_wire = Vec::new();
    server.write_tls(&mut server_wire).unwrap();
    client.read_tls(&mut Cursor::new(server_wire)).unwrap();
    client.process_new_packets().unwrap();

    let mut client_finished = Vec::new();
    client.write_tls(&mut client_finished).unwrap();
    server.read_tls(&mut Cursor::new(client_finished)).unwrap();
    server.process_new_packets().unwrap();

    assert!(!client.is_handshaking());
    assert!(!server.is_handshaking());
    assert!(
        server
            .enable_reality_ed25519_signature_compatibility()
            .is_err()
    );
    assert_eq!(
        client_auth.verification_outcome(),
        RealityCertificateVerification::RealityAuthenticated
    );
}
