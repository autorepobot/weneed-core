// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Registered real Core security matrix; normal bytes are Vision negatives.
use super::*;

#[path = "materials.rs"]
mod materials;
use materials::*;

#[path = "identities.rs"]
mod identities;

#[path = "inner_tls.rs"]
mod inner_tls;

#[path = "establishment.rs"]
mod establishment;

#[path = "fallback.rs"]
mod fallback;

#[path = "tickets.rs"]
mod tickets;

#[path = "reality_no_alpn.rs"]
mod reality_no_alpn;

#[path = "cipher_scope.rs"]
mod cipher_scope;

#[path = "network_notifications.rs"]
mod network_notifications;

#[path = "mixed_outbound.rs"]
mod mixed_outbound;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Outer {
    None,
    Tls,
    Reality,
}

#[derive(Clone, Copy, Debug)]
enum Key {
    X25519,
    MlKem768,
}

#[derive(Clone, Copy, Debug)]
struct Cell {
    outer: Outer,
    appearance: Option<&'static str>,
    rtt: &'static str,
    key: Key,
    vision: bool,
}

impl Cell {
    fn new(outer: Outer, body: usize) -> Self {
        match body {
            0 => Self {
                outer,
                appearance: None,
                rtt: "1rtt",
                key: Key::X25519,
                vision: false,
            },
            1 => match outer {
                Outer::None => Self {
                    outer,
                    appearance: Some("native"),
                    rtt: "1rtt",
                    key: Key::X25519,
                    vision: false,
                },
                Outer::Tls => Self {
                    outer,
                    appearance: Some("xorpub"),
                    rtt: "0rtt",
                    key: Key::X25519,
                    vision: false,
                },
                Outer::Reality => Self {
                    outer,
                    appearance: Some("random"),
                    rtt: "1rtt",
                    key: Key::MlKem768,
                    vision: false,
                },
            },
            2 => match outer {
                Outer::None => Self {
                    outer,
                    appearance: Some("random"),
                    rtt: "1rtt",
                    key: Key::MlKem768,
                    vision: true,
                },
                Outer::Tls => Self {
                    outer,
                    appearance: Some("native"),
                    rtt: "0rtt",
                    key: Key::MlKem768,
                    vision: true,
                },
                Outer::Reality => Self {
                    outer,
                    appearance: Some("xorpub"),
                    rtt: "1rtt",
                    key: Key::X25519,
                    vision: true,
                },
            },
            _ => panic!("unregistered body cell"),
        }
    }

    fn sessions(self) -> usize {
        if self.appearance.is_some() && self.rtt == "0rtt" {
            2
        } else {
            1
        }
    }

    fn encryption(self, server: bool) -> Option<Value> {
        let appearance = self.appearance?;
        let secret = [0x5a; 32];
        let seed = [0x6b; 64];
        let key = match (self.key, server) {
            (Key::X25519, true) => base64(&secret, true),
            (Key::X25519, false) => base64(
                &weneed_vless_encryption::x25519_public_key(&secret).unwrap(),
                true,
            ),
            (Key::MlKem768, true) => base64(&seed, true),
            (Key::MlKem768, false) => base64(
                weneed_vless_encryption::mlkem768_public_key_from_seed(&seed)
                    .unwrap()
                    .as_ref(),
                true,
            ),
        };
        if server {
            Some(json!({
                "mode": appearance,
                "ticketSecs": {"min": 60, "max": 60},
                "padding": [{"probability": 100, "minBytes": 35, "maxBytes": 35}],
                "privateKeys": [key]
            }))
        } else {
            Some(json!({
                "mode": appearance,
                "rtt": self.rtt,
                "padding": [{"probability": 100, "minBytes": 35, "maxBytes": 35}],
                "publicKeys": [key]
            }))
        }
    }
}

struct Assets {
    certificates: Certificates,
    observation: Option<Observation>,
}

impl Assets {
    fn new(outer: Outer) -> Self {
        Self {
            certificates: Certificates::new(),
            observation: (outer == Outer::Reality).then(Observation::new),
        }
    }

    fn large_reality() -> Self {
        Self {
            certificates: Certificates::new(),
            observation: Some(Observation::with_capacity(true)),
        }
    }

    fn stream(&self, value: &mut Value, cell: Cell, server: bool) {
        match cell.outer {
            Outer::None => {
                value.as_object_mut().unwrap().remove("security");
            }
            Outer::Tls => {
                value["security"] = if server {
                    json!({
                        "type": "tls",
                        "settings": {
                            "minVersion": "1.3",
                            "maxVersion": "1.3",
                            "alpn": ["h2"],
                            "certificates": [{"certFile": self.certificates.certificate, "keyFile": self.certificates.key}]
                        }
                    })
                } else {
                    json!({
                        "type": "tls",
                        "settings": {
                            "serverName": TLS_NAME,
                            "minVersion": "1.3",
                            "maxVersion": "1.3",
                            "alpn": ["h2"],
                            "trust": {"caCertFiles": [self.certificates.certificate]}
                        }
                    })
                };
            }
            Outer::Reality => {
                value["security"] = if server {
                    json!({
                        "type": "reality",
                        "settings": {
                            "dest": self.observation.as_ref().unwrap().address.to_string(),
                            "serverNames": [REALITY_NAME],
                            "privateKey": base64(&REALITY_SECRET, true),
                            "shortIds": ["1020304050607080"]
                        }
                    })
                } else {
                    json!({
                        "type": "reality",
                        "settings": {
                            "fingerprint": "chrome",
                            "serverName": REALITY_NAME,
                            "publicKey": base64(&weneed_vless_encryption::x25519_public_key(&REALITY_SECRET).unwrap(), true),
                            "shortId": "1020304050607080",
                            "clientVer": "26.6.27"
                        }
                    })
                };
            }
        }
    }
}

// These cases verify authentication and parent reuse. A tighter inner timer can
// turn a valid handshake or a typed identity rejection into a timeout under load.
// Both phases share one non-renewing budget inside the fixture's outer bound.
fn reality_fixture_deadlines() -> RealityClientDeadlinePolicy {
    RealityClientDeadlinePolicy::new(
        HANDSHAKE_LIMIT,
        HANDSHAKE_LIMIT,
        HANDSHAKE_LIMIT,
        Duration::from_millis(10),
    )
    .expect("bounded REALITY fixture")
}

fn core_security() -> CoreVlessClientConfig {
    use rustls::client::WebPkiServerVerifier;
    use rustls::pki_types::CertificateDer;
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut roots = rustls::RootCertStore::empty();
    roots.add(CertificateDer::from(ORDINARY_ROOT)).unwrap();
    let verifier =
        WebPkiServerVerifier::builder_with_provider(Arc::new(roots), Arc::clone(&provider))
            .build()
            .unwrap();
    CoreVlessClientConfig::new(reality_fixture_deadlines(), [26, 6, 27], provider, verifier)
}

fn start_secure_client(value: &Value, mut listener: TcpListener, outer: Outer) -> CoreInstance {
    let mut value = std::borrow::Cow::Borrowed(value);
    let mut retries_left = 2;
    loop {
        let address = listener.local_addr().unwrap();
        let plan = parse_native_config_json(&value.to_string()).unwrap();
        let builder = CoreInstanceBuilder::new(plan, NoLocalDns, FirstAddress, platform(), policy());
        let prepared = if outer == Outer::Reality {
            builder.with_vless_client(core_security()).prepare()
        } else {
            builder.prepare()
        }
        .unwrap();
        drop(listener);

        match prepared.start() {
            Ok(client) => return client,
            Err(error)
                if retries_left > 0
                    && matches!(
                        error.failure(),
                        crate::CoreStartFailure::NativeRawSocks {
                            kind: std::io::ErrorKind::AddrInUse
                        }
                    )
                    && error.report().cleanup_failures().is_empty()
                    && !error.report().cleanup_failures_truncated()
                    && !error.report().shutdown_bound_exceeded() =>
            {
                eprintln!(
                    "gRPC SOCKS startup at {address} failed: {error:?}; retrying on a fresh port"
                );
                retries_left -= 1;
                listener = reservation();
                if listener.local_addr().unwrap() == address {
                    listener = reservation();
                }
                value.to_mut()["inbound"][0]["listen"]["port"] =
                    json!(listener.local_addr().unwrap().port());
            }
            Err(error) => panic!("gRPC SOCKS startup at {address} failed: {error:?}"),
        }
    }
}

fn values(
    cell: Cell,
    multi: bool,
    assets: &Assets,
    client: SocketAddr,
    server: SocketAddr,
) -> (Value, Value) {
    let mut server_value = server_value(server);
    let mut client_value = client_value(client, server, multi);
    if let Some(decryption) = cell.encryption(true) {
        server_value["inbound"][0]["settings"]["decryption"] = decryption;
    }
    if let Some(encryption) = cell.encryption(false) {
        client_value["outbound"][0]["settings"]["encryption"] = encryption;
    }
    if cell.vision {
        server_value["inbound"][0]["settings"]["users"][0]["flow"] = json!("vision");
        client_value["outbound"][0]["settings"]["flow"] = json!("vision");
    }
    assets.stream(&mut server_value["inbound"][0], cell, true);
    assets.stream(&mut client_value["outbound"][0], cell, false);
    (client_value, server_value)
}

fn pair(cell: Cell, multi: bool, assets: &Assets) -> Pair {
    let server_listener = reservation();
    let client_listener = reservation();
    let (client_value, server_value) = values(
        cell,
        multi,
        assets,
        client_listener.local_addr().unwrap(),
        server_listener.local_addr().unwrap(),
    );
    let server = start_server(&server_value, server_listener);
    let client = start_secure_client(&client_value, client_listener, cell.outer);
    Pair { client, server }
}

fn assert_client_security(records: &[CoreNativeRawSocksSessionRecord], cell: Cell) {
    for record in records {
        let io = &record.report.io;
        assert_eq!(
            io.security,
            Some(match cell.outer {
                Outer::None => VlessRawSecurity::Plain,
                Outer::Tls => VlessRawSecurity::Tls,
                Outer::Reality => VlessRawSecurity::Reality,
            }),
            "{record:?}"
        );
        if cell.outer == Outer::Tls {
            assert_eq!(io.negotiated_tls_version, Some(0x0304), "{record:?}");
            assert_eq!(
                io.negotiated_alpn_escaped.as_deref(),
                Some("h2"),
                "{record:?}"
            );
        }
        if cell.outer == Outer::Reality {
            assert!(io.authenticated_at.is_some(), "{record:?}");
        }
        assert!(
            !io.encryption_direct_read_committed,
            "non-TLS business is not Direct: {record:?}"
        );
        assert!(
            !io.encryption_direct_write_committed,
            "non-TLS business is not Direct: {record:?}"
        );
    }
    if cell.appearance.is_some() {
        assert_eq!(
            records[0].report.io.encryption_handshake_mode,
            Some(VlessRawEncryptionHandshake::OneRtt)
        );
        if cell.rtt == "0rtt" {
            assert_eq!(
                records[1].report.io.encryption_handshake_mode,
                Some(VlessRawEncryptionHandshake::ZeroRtt)
            );
        }
    }
}

fn run_matrix(outer: Outer, body: usize) {
    let cell = Cell::new(outer, body);
    for multi in [false, true] {
        let assets = Assets::new(outer);
        let Pair { client, server } = pair(cell, multi, &assets);
        for sequence in 0..cell.sessions() {
            let salt = 101 + sequence;
            let target = Target::after_upload_eof(payload(70_003, salt), payload(79_111, salt + 1));
            exchange(client.listener_addrs()[0], target.address, salt);
            target.join();
        }
        let grpc = wait_client(&client.control(), cell.sessions())
            .grpc
            .unwrap();
        assert_eq!(grpc.h2_connections_created, 1, "{grpc:?}");
        let records = finish_client(client, cell.sessions(), 0);
        assert_client_security(&records, cell);
        let server = finish_server(server, cell.sessions(), cell.sessions());
        if cell.vision {
            assert_eq!(
                (
                    server.encryption_direct_read_committed,
                    server.encryption_direct_write_committed
                ),
                (0, 0)
            );
        }
        eprintln!(
            "GRPC_SECURITY_CELL outer={outer:?} body={body} multi={multi} appearance={:?} rtt={} key={:?} sessions={} non_tls_business=true client={grpc:?}",
            cell.appearance,
            cell.rtt,
            cell.key,
            cell.sessions()
        );
    }
}

#[test]
fn grpc_core_matrix_none_none_tun_and_multi() {
    run_matrix(Outer::None, 0);
}
#[test]
fn grpc_core_matrix_tls_none_tun_and_multi() {
    run_matrix(Outer::Tls, 0);
}
#[test]
fn grpc_core_matrix_reality_none_tun_and_multi() {
    run_matrix(Outer::Reality, 0);
}
#[test]
fn grpc_core_matrix_none_native_one_rtt_tun_and_multi() {
    run_matrix(Outer::None, 1);
}
#[test]
fn grpc_core_matrix_tls_xorpub_zero_rtt_ticket_reuse_tun_and_multi() {
    run_matrix(Outer::Tls, 1);
}
#[test]
fn grpc_core_matrix_reality_random_mlkem_tun_and_multi() {
    run_matrix(Outer::Reality, 1);
}
#[test]
fn grpc_core_matrix_none_random_vision_mlkem_non_tls_negative_tun_and_multi() {
    run_matrix(Outer::None, 2);
}
#[test]
fn grpc_core_matrix_tls_native_vision_zero_rtt_mlkem_non_tls_negative_tun_and_multi() {
    run_matrix(Outer::Tls, 2);
}
#[test]
fn grpc_core_matrix_reality_xorpub_vision_non_tls_negative_tun_and_multi() {
    run_matrix(Outer::Reality, 2);
}

#[test]
fn grpc_browser_profiles_tls_and_mldsa_reality_tun_multi_reuse_verified_parent() {
    for fingerprint in ["chrome", "firefox", "safari"] {
        for outer in [Outer::Tls, Outer::Reality] {
            for multi in [false, true] {
                let cell = Cell::new(outer, 0);
                let assets = if outer == Outer::Reality {
                    Assets::large_reality()
                } else {
                    Assets::new(outer)
                };
                let server_listener = reservation();
                let client_listener = reservation();
                let (mut client_value, mut server_value) = values(
                    cell,
                    multi,
                    &assets,
                    client_listener.local_addr().unwrap(),
                    server_listener.local_addr().unwrap(),
                );
                client_value["outbound"][0]["security"]["settings"]["fingerprint"] =
                    json!(fingerprint);
                if outer == Outer::Reality {
                    let template = weneed_reality_server::RealityCertificateTemplate::generate_with_mldsa65_seed(&MLDSA_SEED).unwrap();
                    server_value["inbound"][0]["security"]["settings"]["mldsa65Seed"] =
                        json!(base64(&MLDSA_SEED, true));
                    client_value["outbound"][0]["security"]["settings"]["mldsa65Verify"] =
                        json!(base64(template.mldsa65_verify_key().unwrap(), true));
                }
                let server = start_server(&server_value, server_listener);
                let client = start_secure_client(&client_value, client_listener, outer);
                for salt in [101, 103] {
                    let target =
                        Target::after_upload_eof(payload(70_003, salt), payload(79_111, salt + 1));
                    exchange(client.listener_addrs()[0], target.address, salt);
                    target.join();
                }
                let grpc = wait_client(&client.control(), 2).grpc.unwrap();
                assert_eq!(
                    grpc.h2_connections_created, 1,
                    "fingerprint={fingerprint} outer={outer:?} multi={multi}: {grpc:?}"
                );
                let records = finish_client(client, 2, 0);
                assert_client_security(&records, cell);
                finish_server(server, 2, 2);
                eprintln!(
                    "GRPC_BROWSER_PROFILE fingerprint={fingerprint} outer={outer:?} multi={multi} sessions=2 parents=1 exact_bidirectional_payload=true joined=true"
                );
            }
        }
    }
}
