// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::sync::{Arc, Mutex};

use rustls::client::{
    ClientHelloProfile, ClientHelloSessionIdContext, ClientHelloSessionIdProvider,
    ClientSessionStore, Resumption, Tls12ClientSessionValue, Tls13ClientSessionValue,
};
use rustls::crypto::{CryptoProvider, SupportedKxGroup};
use rustls::pki_types::ServerName;
use rustls::{ClientConfig, ClientConnection, Error, NamedGroup, RootCertStore};

const SESSION_ID: [u8; 32] = [0x5a; 32];
const HELLO_RETRY_REQUEST_RANDOM: [u8; 32] = [
    0xcf, 0x21, 0xad, 0x74, 0xe5, 0x9a, 0x61, 0x11, 0xbe, 0x1d, 0x8c, 0x02, 0x1e, 0x65, 0xb8, 0x91,
    0xc2, 0xa2, 0x11, 0x16, 0x7a, 0xbb, 0x8c, 0x5e, 0x07, 0x9e, 0x09, 0xe2, 0xc8, 0xa8, 0x33, 0x9c,
];

fn x25519(provider: &CryptoProvider) -> &'static dyn SupportedKxGroup {
    provider
        .kx_groups
        .iter()
        .copied()
        .find(|group| group.name() == NamedGroup::X25519)
        .expect("aws-lc-rs provider must include X25519")
}

#[derive(Debug)]
struct RecordingProvider {
    calls: Arc<Mutex<Vec<Vec<u8>>>>,
}

impl ClientHelloSessionIdProvider for RecordingProvider {
    fn session_id(&self, context: ClientHelloSessionIdContext<'_>) -> Result<[u8; 32], Error> {
        if context.extra_key_exchange_group() != Some(NamedGroup::X25519) {
            return Err(Error::General(
                "test expected a reusable X25519 component".into(),
            ));
        }

        let encoded = context.encoded_client_hello();
        assert_eq!(&encoded[6..38], context.random());
        assert_eq!(encoded[38], 32);
        assert_eq!(&encoded[39..71], &[0u8; 32]);
        self.calls.lock().unwrap().push(encoded.to_vec());
        Ok(SESSION_ID)
    }
}

#[derive(Debug)]
struct FailingProvider;

impl ClientHelloSessionIdProvider for FailingProvider {
    fn session_id(&self, _context: ClientHelloSessionIdContext<'_>) -> Result<[u8; 32], Error> {
        Err(Error::General("intentional provider failure".into()))
    }
}

#[derive(Debug)]
struct HostileResumptionStore;

impl ClientSessionStore for HostileResumptionStore {
    fn set_kx_hint(&self, _server_name: ServerName<'static>, _group: NamedGroup) {}

    fn kx_hint(&self, _server_name: &ServerName<'_>) -> Option<NamedGroup> {
        Some(NamedGroup::secp256r1)
    }

    fn set_tls12_session(
        &self,
        _server_name: ServerName<'static>,
        _value: Tls12ClientSessionValue,
    ) {
    }

    fn tls12_session(&self, _server_name: &ServerName<'_>) -> Option<Tls12ClientSessionValue> {
        panic!("profile must not retrieve TLS 1.2 sessions")
    }

    fn remove_tls12_session(&self, _server_name: &ServerName<'static>) {}

    fn insert_tls13_ticket(
        &self,
        _server_name: ServerName<'static>,
        _value: Tls13ClientSessionValue,
    ) {
    }

    fn take_tls13_ticket(
        &self,
        _server_name: &ServerName<'static>,
    ) -> Option<Tls13ClientSessionValue> {
        panic!("profile must not retrieve TLS 1.3 tickets")
    }
}

fn client_config(provider: Arc<dyn ClientHelloSessionIdProvider>) -> Arc<ClientConfig> {
    Arc::new(
        ClientConfig::builder_with_provider(
            Arc::new(rustls::crypto::aws_lc_rs::default_provider()),
        )
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_root_certificates(RootCertStore::empty())
        .with_no_client_auth()
        .with_client_hello_session_id_provider(provider),
    )
}

fn profiled_client_config(provider: Arc<dyn ClientHelloSessionIdProvider>) -> Arc<ClientConfig> {
    Arc::new(
        ClientConfig::builder_with_provider(
            Arc::new(rustls::crypto::aws_lc_rs::default_provider()),
        )
        .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])
        .unwrap()
        .with_root_certificates(RootCertStore::empty())
        .with_no_client_auth()
        .with_client_hello_profile(ClientHelloProfile::Chrome133)
        .with_client_hello_session_id_provider(provider),
    )
}

fn handshake_record(handshake_type: u8, body: &[u8]) -> Vec<u8> {
    let handshake_len = u32::try_from(body.len()).unwrap();
    let mut handshake = Vec::with_capacity(4 + body.len());
    handshake.push(handshake_type);
    handshake.extend_from_slice(&handshake_len.to_be_bytes()[1..]);
    handshake.extend_from_slice(body);

    let record_len = u16::try_from(handshake.len()).unwrap();
    let mut record = Vec::with_capacity(5 + handshake.len());
    record.extend_from_slice(&[22, 3, 3]);
    record.extend_from_slice(&record_len.to_be_bytes());
    record.extend_from_slice(&handshake);
    record
}

fn hello_retry_request(session_id: &[u8; 32]) -> Vec<u8> {
    hello_retry_request_group(session_id, 0x0017, false)
}

fn hello_retry_request_group(session_id: &[u8; 32], group: u16, cookie: bool) -> Vec<u8> {
    let mut body = Vec::new();
    body.extend_from_slice(&[3, 3]);
    body.extend_from_slice(&HELLO_RETRY_REQUEST_RANDOM);
    body.push(32);
    body.extend_from_slice(session_id);
    body.extend_from_slice(&[0x13, 0x01, 0]);

    let mut extensions = vec![
        0x00, 0x2b, 0x00, 0x02, 0x03, 0x04, // supported_versions: TLS 1.3
        0x00, 0x33, 0x00, 0x02, 0x00, 0x17, // key_share: secp256r1
    ];
    extensions[10..12].copy_from_slice(&group.to_be_bytes());
    if cookie {
        extensions.extend_from_slice(&[0, 44, 0, 4, 0, 2, 0xab, 0xcd]);
    }
    body.extend_from_slice(&u16::try_from(extensions.len()).unwrap().to_be_bytes());
    body.extend_from_slice(&extensions);
    handshake_record(2, &body)
}

#[test]
fn browser_profiles_reject_hrr_for_an_offered_group_even_with_cookie() {
    for profile in [
        ClientHelloProfile::Chrome133,
        ClientHelloProfile::Firefox148,
        ClientHelloProfile::Safari26_3,
    ] {
        let mut groups = vec![0x11ec, 0x001d];
        if profile == ClientHelloProfile::Firefox148 {
            groups.push(0x0017);
        }
        for group in groups {
            let config = ClientConfig::builder_with_provider(Arc::new(
                rustls::crypto::aws_lc_rs::default_provider(),
            ))
            .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])
            .unwrap()
            .with_root_certificates(RootCertStore::empty())
            .with_no_client_auth()
            .with_client_hello_profile(profile)
            .with_client_hello_session_id_provider(Arc::new(RecordingProvider {
                calls: Arc::new(Mutex::new(Vec::new())),
            }));
            let mut client = ClientConnection::new(
                Arc::new(config),
                ServerName::try_from("example.com").unwrap(),
            )
            .unwrap();
            let hrr = hello_retry_request_group(&SESSION_ID, group, true);
            client.read_tls(&mut hrr.as_slice()).unwrap();
            assert!(
                matches!(
                    client.process_new_packets(),
                    Err(Error::PeerMisbehaved(
                        rustls::PeerMisbehaved::IllegalHelloRetryRequestWithOfferedGroup
                    ))
                ),
                "{profile:?}/{group:04x}"
            );
        }
    }
}

fn first_client_hello(wire: &[u8]) -> &[u8] {
    let mut offset = 0;
    while offset + 5 <= wire.len() {
        let content_type = wire[offset];
        let length = usize::from(u16::from_be_bytes([wire[offset + 3], wire[offset + 4]]));
        let payload_start = offset + 5;
        let payload_end = payload_start + length;
        assert!(payload_end <= wire.len());
        if content_type == 22 && length >= 4 && wire[payload_start] == 1 {
            return &wire[payload_start..payload_end];
        }
        offset = payload_end;
    }
    panic!("wire data did not contain a ClientHello");
}

fn client_hello_extensions(client_hello: &[u8]) -> Vec<(u16, Vec<u8>)> {
    let mut cursor = 39 + usize::from(client_hello[38]);
    let cipher_suites_len = usize::from(u16::from_be_bytes([
        client_hello[cursor],
        client_hello[cursor + 1],
    ]));
    cursor += 2 + cipher_suites_len;
    let compression_len = usize::from(client_hello[cursor]);
    cursor += 1 + compression_len;
    let extensions_len = usize::from(u16::from_be_bytes([
        client_hello[cursor],
        client_hello[cursor + 1],
    ]));
    cursor += 2;
    let extensions_end = cursor + extensions_len;
    let mut extensions = Vec::new();
    while cursor < extensions_end {
        let extension_type = u16::from_be_bytes([client_hello[cursor], client_hello[cursor + 1]]);
        let body_len = usize::from(u16::from_be_bytes([
            client_hello[cursor + 2],
            client_hello[cursor + 3],
        ]));
        cursor += 4;
        extensions.push((
            extension_type,
            client_hello[cursor..cursor + body_len].to_vec(),
        ));
        cursor += body_len;
    }
    assert_eq!(cursor, extensions_end);
    extensions
}

fn key_share_groups(data: &[u8]) -> Vec<u16> {
    let mut cursor = 2;
    let end = cursor + usize::from(u16::from_be_bytes([data[0], data[1]]));
    let mut groups = Vec::new();
    while cursor < end {
        groups.push(u16::from_be_bytes([data[cursor], data[cursor + 1]]));
        let key_len = usize::from(u16::from_be_bytes([data[cursor + 2], data[cursor + 3]]));
        cursor += 4 + key_len;
    }
    assert_eq!(cursor, end);
    groups
}

fn is_grease(value: u16) -> bool {
    value & 0x0f0f == 0x0a0a && value.to_be_bytes()[0] == value.to_be_bytes()[1]
}

#[test]
fn provider_sees_zero_session_id_and_wire_uses_returned_value() {
    let calls = Arc::new(Mutex::new(Vec::new()));
    let provider = Arc::new(RecordingProvider {
        calls: Arc::clone(&calls),
    });

    let server_name = ServerName::try_from("example.com").unwrap().to_owned();
    let mut client = ClientConnection::new(client_config(provider), server_name).unwrap();
    let mut wire = Vec::new();
    client.write_tls(&mut wire).unwrap();

    assert_eq!(wire[0], 22, "first record must be a handshake record");
    let record_len = usize::from(u16::from_be_bytes([wire[3], wire[4]]));
    let handshake = &wire[5..5 + record_len];
    assert_eq!(handshake[0], 1, "first handshake must be ClientHello");
    assert_eq!(handshake[38], 32);
    assert_eq!(&handshake[39..71], &SESSION_ID);

    let calls = calls.lock().unwrap();
    assert_eq!(calls.len(), 1);
    let mut expected = handshake.to_vec();
    expected[39..71].fill(0);
    assert_eq!(calls[0], expected);

    let extensions = client_hello_extensions(handshake);
    assert!(!extensions.iter().any(|(typ, _)| *typ == 0x44cd));
    assert!(!is_grease(extensions[0].0));
}

#[test]
fn extra_agreement_preserves_regular_tls_key_exchange() {
    let provider = rustls::crypto::aws_lc_rs::default_provider();
    let group = x25519(&provider);
    let client = group.start().unwrap();
    let reality_server = group.start().unwrap();
    let tls_server = group.start().unwrap();

    let client_public_key = client.pub_key().to_vec();
    let reality_server_public_key = reality_server.pub_key().to_vec();
    let tls_server_public_key = tls_server.pub_key().to_vec();

    assert_eq!(client.extra_key_exchange_group(), Some(NamedGroup::X25519));
    assert!(client.derive_extra_secret(&[0u8; 31]).is_err());
    let first = client
        .derive_extra_secret(&reality_server_public_key)
        .unwrap();
    let repeated = client
        .derive_extra_secret(&reality_server_public_key)
        .unwrap();
    assert_eq!(first.secret_bytes(), repeated.secret_bytes());

    let client_tls = client.complete(&tls_server_public_key).unwrap();
    let server_tls = tls_server.complete(&client_public_key).unwrap();
    assert_eq!(client_tls.secret_bytes(), server_tls.secret_bytes());
}

#[test]
fn provider_error_aborts_connection_construction() {
    let server_name = ServerName::try_from("example.com").unwrap().to_owned();
    let result = ClientConnection::new(client_config(Arc::new(FailingProvider)), server_name);
    assert!(matches!(
        result,
        Err(Error::General(message)) if message == "intentional provider failure"
    ));
}

#[test]
fn hello_retry_request_reuses_session_id_without_calling_provider_again() {
    let calls = Arc::new(Mutex::new(Vec::new()));
    let provider = Arc::new(RecordingProvider {
        calls: Arc::clone(&calls),
    });
    let server_name = ServerName::try_from("example.com").unwrap().to_owned();
    let mut client = ClientConnection::new(client_config(provider), server_name).unwrap();

    let mut initial_wire = Vec::new();
    client.write_tls(&mut initial_wire).unwrap();
    assert_eq!(&first_client_hello(&initial_wire)[39..71], &SESSION_ID);

    let hrr = hello_retry_request(&SESSION_ID);
    client.read_tls(&mut hrr.as_slice()).unwrap();
    client.process_new_packets().unwrap();

    let mut retry_wire = Vec::new();
    client.write_tls(&mut retry_wire).unwrap();
    assert_eq!(&first_client_hello(&retry_wire)[39..71], &SESSION_ID);
    assert_eq!(calls.lock().unwrap().len(), 1);
}

#[test]
fn chrome133_profile_reuses_connection_state_across_hello_retry_request() {
    let calls = Arc::new(Mutex::new(Vec::new()));
    let provider = Arc::new(RecordingProvider {
        calls: Arc::clone(&calls),
    });
    let server_name = ServerName::try_from("example.com").unwrap().to_owned();
    let mut client = ClientConnection::new(profiled_client_config(provider), server_name).unwrap();

    let mut initial_wire = Vec::new();
    client.write_tls(&mut initial_wire).unwrap();
    let initial_hello = first_client_hello(&initial_wire);
    let initial_extensions = client_hello_extensions(initial_hello);
    assert_eq!(initial_extensions.len(), 18);
    assert!(is_grease(initial_extensions[0].0));
    assert!(is_grease(initial_extensions[17].0));

    let hrr = hello_retry_request(&SESSION_ID);
    client.read_tls(&mut hrr.as_slice()).unwrap();
    client.process_new_packets().unwrap();

    let mut retry_wire = Vec::new();
    client.write_tls(&mut retry_wire).unwrap();
    let retry_hello = first_client_hello(&retry_wire);
    let retry_extensions = client_hello_extensions(retry_hello);

    assert_eq!(&retry_hello[39..71], &SESSION_ID);
    assert_eq!(calls.lock().unwrap().len(), 1);
    assert_eq!(
        initial_extensions
            .iter()
            .map(|(typ, _)| *typ)
            .collect::<Vec<_>>(),
        retry_extensions
            .iter()
            .map(|(typ, _)| *typ)
            .collect::<Vec<_>>()
    );
    for extension_type in [initial_extensions[0].0, 65037, initial_extensions[17].0] {
        let initial = initial_extensions
            .iter()
            .find(|(typ, _)| *typ == extension_type)
            .unwrap();
        let retry = retry_extensions
            .iter()
            .find(|(typ, _)| *typ == extension_type)
            .unwrap();
        assert_eq!(initial, retry);
    }
}

#[test]
fn chrome133_profile_rejects_tls13_only_configuration() {
    let config = Arc::new(
        ClientConfig::builder_with_provider(
            Arc::new(rustls::crypto::aws_lc_rs::default_provider()),
        )
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_root_certificates(RootCertStore::empty())
        .with_no_client_auth()
        .with_client_hello_profile(ClientHelloProfile::Chrome133),
    );
    let server_name = ServerName::try_from("example.com").unwrap().to_owned();
    let result = ClientConnection::new(config, server_name);
    assert!(matches!(
        result,
        Err(Error::General(message)) if message.contains("requires both TLS 1.2 and TLS 1.3")
    ));
}

#[test]
fn chrome133_profile_honors_explicit_alpn_and_rejects_malformed_alpn_token() {
    let base_config = || {
        ClientConfig::builder_with_provider(Arc::new(
            rustls::crypto::aws_lc_rs::default_provider(),
        ))
        .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])
        .unwrap()
        .with_root_certificates(RootCertStore::empty())
        .with_no_client_auth()
        .with_client_hello_profile(ClientHelloProfile::Chrome133)
    };
    let server_name = ServerName::try_from("example.com").unwrap().to_owned();

    // Spec L1573 + P0-01: explicit ["h2"] and [] stay on Chrome133 (ALPS gated on h2).
    for (alpn, expect_alps) in [
        (vec![b"h2".to_vec()], true),
        (vec![b"http/1.1".to_vec()], false),
        (vec![], false),
    ] {
        let mut config = base_config();
        config.alpn_protocols = alpn;
        let mut conn = ClientConnection::new(Arc::new(config), server_name.clone()).unwrap();
        let mut wire = Vec::new();
        conn.write_tls(&mut wire).unwrap();
        let has_alps = parse_extension_types_from_record(&wire).contains(&0x44cd);
        assert_eq!(has_alps, expect_alps);
    }

    // Malformed zero-length ALPN token must still fail closed.
    let mut bad = base_config();
    bad.alpn_protocols = vec![vec![]];
    let result = ClientConnection::new(Arc::new(bad), server_name);
    assert!(matches!(
        result,
        Err(Error::General(message)) if message.contains("ALPN entries")
    ));
}

fn parse_extension_types_from_record(record: &[u8]) -> Vec<u16> {
    assert_eq!(record[0], 22);
    let rec_len = u16::from_be_bytes([record[3], record[4]]) as usize;
    let body = &record[9..5 + rec_len];
    let mut i = 2 + 32;
    let sid_len = body[i] as usize;
    i += 1 + sid_len;
    let cs_len = u16::from_be_bytes([body[i], body[i + 1]]) as usize;
    i += 2 + cs_len;
    let compression_len = body[i] as usize;
    i += 1 + compression_len;
    let exts_len = u16::from_be_bytes([body[i], body[i + 1]]) as usize;
    i += 2;
    let end = i + exts_len;
    let mut out = Vec::new();
    while i < end {
        let typ = u16::from_be_bytes([body[i], body[i + 1]]);
        let len = u16::from_be_bytes([body[i + 2], body[i + 3]]) as usize;
        out.push(typ);
        i += 4 + len;
    }
    out
}

#[test]
fn chrome133_profile_rejects_missing_brotli() {
    let mut config = ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])
    .unwrap()
    .with_root_certificates(RootCertStore::empty())
    .with_no_client_auth()
    .with_client_hello_profile(ClientHelloProfile::Chrome133);
    config.cert_decompressors.clear();
    let server_name = ServerName::try_from("example.com").unwrap().to_owned();
    let result = ClientConnection::new(Arc::new(config), server_name);
    assert!(matches!(
        result,
        Err(Error::General(message)) if message.contains("requires Brotli")
    ));
}

#[test]
fn chrome133_profile_ignores_resumption_store_and_kx_hint_after_configuration() {
    let mut config = ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])
    .unwrap()
    .with_root_certificates(RootCertStore::empty())
    .with_no_client_auth()
    .with_client_hello_profile(ClientHelloProfile::Chrome133);
    config.resumption = Resumption::store(Arc::new(HostileResumptionStore));

    let server_name = ServerName::try_from("example.com").unwrap().to_owned();
    let mut client = ClientConnection::new(Arc::new(config), server_name).unwrap();
    let mut wire = Vec::new();
    client.write_tls(&mut wire).unwrap();
    let extensions = client_hello_extensions(first_client_hello(&wire));
    let key_share = extensions
        .iter()
        .find(|(typ, _)| *typ == 51)
        .map(|(_, data)| data.as_slice())
        .unwrap();
    let groups = key_share_groups(key_share);

    assert!(is_grease(groups[0]));
    assert_eq!(&groups[1..], &[0x11ec, 0x001d]);
}
