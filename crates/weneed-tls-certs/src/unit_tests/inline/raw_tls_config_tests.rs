// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::*;
use std::sync::Arc;
use rustls::ServerConfig;
use rustls::pki_types::ServerName;

#[cfg(windows)]
#[test]
fn material_path_prefix_filter_performs_no_filesystem_access() {
    // Invoke only the lexical helper, never read_material on remote paths.
    for path in [
        r"\\raw-tls-test.invalid\share\ca.pem",
        "//raw-tls-test.invalid/share/ca.pem",
        r"\\?\UNC\raw-tls-test.invalid\share\ca.pem",
        r"\\.\pipe\raw-tls-test",
        r"\\?\GLOBALROOT\Device\HarddiskVolume1\ca.pem",
        r"\\?\Volume{00000000-0000-0000-0000-000000000000}\ca.pem",
        r"C:ca.pem",
    ] {
        assert!(!supported_material_path(path));
    }
    for path in [
        r"C:\raw-tls-test\ca.pem",
        "C:/raw-tls-test/ca.pem",
        r"\\?\C:\raw-tls-test\ca.pem",
    ] {
        assert!(supported_material_path(path));
    }
}

#[cfg(not(windows))]
#[test]
fn material_path_filter_preserves_unix_absolute_paths() {
    assert!(supported_material_path("/tmp/raw-tls-test/ca.pem"));
    assert!(!supported_material_path("relative/ca.pem"));
    assert!(!supported_material_path("/tmp/ca\0.pem"));
}

struct MaterialDirectory(std::path::PathBuf);

impl MaterialDirectory {
    fn new() -> Self {
        static NEXT: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
        let directory = std::env::temp_dir().join(format!(
            "raw-tls-material-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        ));
        std::fs::create_dir(&directory).unwrap();
        Self(directory)
    }

    fn write(&self, name: &str, bytes: &[u8]) -> String {
        let path = self.0.join(name);
        std::fs::write(&path, bytes).unwrap();
        path.to_string_lossy().into_owned()
    }
}

impl Drop for MaterialDirectory {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

// rcgen's locked features exclude its PEM exporter. Encode only generated
// test material; production parsing is provided by rustls pki_types.
fn pem(label: &str, der: &[u8]) -> Vec<u8> {
    const ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut output = format!("-----BEGIN {label}-----\n");
    for chunk in der.chunks(3) {
        let a = chunk[0];
        let b = chunk.get(1).copied().unwrap_or(0);
        let c = chunk.get(2).copied().unwrap_or(0);
        output.push(char::from(ALPHABET[usize::from(a >> 2)]));
        output.push(char::from(ALPHABET[usize::from(((a & 3) << 4) | (b >> 4))]));
        output.push(if chunk.len() > 1 {
            char::from(ALPHABET[usize::from(((b & 15) << 2) | (c >> 6))])
        } else {
            '='
        });
        output.push(if chunk.len() > 2 {
            char::from(ALPHABET[usize::from(c & 63)])
        } else {
            '='
        });
    }
    output.push_str("\n-----END ");
    output.push_str(label);
    output.push_str("-----\n");
    output.into_bytes()
}

fn server_plan(certificate: &str, key: &str) -> weneed_config_adapter::CoreConfigPlan {
    weneed_config_adapter::parse_native_config_json(
        &serde_json::json!({
            "general": {"schema": {"major": 1, "minor": 0}},
            "inbound": [{
                "tag": "in-tls",
                "protocol": "vless",
                "listen": {"address": "127.0.0.1", "port": 20000},
                "settings": {"users": [{"uuid": "b831381d-6324-4d53-ad4f-8cda48b30811"}]},
                "security": {
                    "type": "tls",
                    "settings": {
                        "alpn": [],
                        "sessionTickets": false,
                        "certificates": [{"certFile": certificate, "keyFile": key}]
                    }
                }
            }],
            "outbound": [{"tag": "d", "protocol": "direct"}],
            "route": {"final": "d"}
        })
        .to_string(),
    )
    .unwrap()
}

fn prepared_test_server(
    plan: &weneed_config_adapter::CoreConfigPlan,
) -> Result<Arc<ServerConfig>, RawTlsConfigError> {
    let weneed_config_adapter::StreamSecurityPlan::Tls(tls) =
        plan.inbounds()[0].stream().unwrap().security()
    else {
        panic!("TLS expected");
    };
    prepared_server(tls.raw_server().unwrap())
}

#[test]
fn preparation_validates_static_key_match_and_shares_immutable_snapshot() {
    let files = MaterialDirectory::new();
    let certificate =
        rcgen::generate_simple_self_signed(vec!["edge.example".to_owned()]).unwrap();
    let other = rcgen::generate_simple_self_signed(vec!["edge.example".to_owned()]).unwrap();
    let cert_path = files.write(
        "certificate.pem",
        &pem("CERTIFICATE", certificate.cert.der()),
    );
    let key_path = files.write(
        "key.pem",
        &pem("PRIVATE KEY", &certificate.signing_key.serialize_der()),
    );
    let wrong_path = files.write(
        "wrong.pem",
        &pem("PRIVATE KEY", &other.signing_key.serialize_der()),
    );
    assert_eq!(
        prepared_test_server(&server_plan(&cert_path, &wrong_path)).unwrap_err(),
        RawTlsConfigError::CertificateKeyMismatch
    );
    let config = prepared_test_server(&server_plan(&cert_path, &key_path)).unwrap();
    assert_eq!(config.send_tls13_tickets, 0);
    assert_eq!(config.max_early_data_size, 0);
    assert_eq!(config.alpn_protocols, Vec::<Vec<u8>>::new());
    files.write("key.pem", b"changed after prepare");
    assert!(rustls::ServerConnection::new(config).is_ok());
    assert!(prepared_test_server(&server_plan(&cert_path, &key_path)).is_err());
}

#[test]
fn preparation_rejects_invalid_name_and_loads_explicit_replacement_roots() {
    let files = MaterialDirectory::new();
    let certificate =
        rcgen::generate_simple_self_signed(vec!["edge.example".to_owned()]).unwrap();
    let cert_path = files.write("root.pem", &pem("CERTIFICATE", certificate.cert.der()));
    let make = |address: &str, server_name: Option<&str>, roots: Option<Vec<&str>>| {
        let mut settings = serde_json::json!({"alpn": []});
        if let Some(name) = server_name {
            settings["serverName"] = serde_json::json!(name);
        }
        if let Some(roots) = roots {
            settings["trust"] = serde_json::json!({"caCertFiles": roots});
        }
        weneed_config_adapter::parse_native_config_json(
            &serde_json::json!({
                "general": {"schema": {"major": 1, "minor": 0}},
                "inbound": [{
                    "tag": "in-socks",
                    "protocol": "socks",
                    "listen": {"address": "127.0.0.1", "port": 20001},
                    "settings": {"udpRelay": false}
                }],
                "outbound": [{
                    "tag": "out-tls",
                    "protocol": "vless",
                    "server": {"address": address, "port": 443},
                    "settings": {"uuid": "b831381d-6324-4d53-ad4f-8cda48b30811"},
                    "security": {"type": "tls", "settings": settings}
                }],
                "route": {"final": "out-tls"}
            })
            .to_string(),
        )
    };
    assert!(make("edge.example", Some("bad name"), None).is_err());
    let plan = make("edge.example", Some("edge.example"), Some(vec![&cert_path])).unwrap();
    let weneed_config_adapter::StreamSecurityPlan::Tls(tls) =
        plan.outbounds()[0].stream().unwrap().security()
    else {
        panic!("TLS expected");
    };
    let config = prepared_client(tls.raw_client().unwrap()).unwrap();
    assert!(!config.enable_early_data);
    assert_eq!(config.alpn_protocols, Vec::<Vec<u8>>::new());
    let builtin = make("127.0.0.1", None, None).unwrap();
    let weneed_config_adapter::StreamSecurityPlan::Tls(tls) =
        builtin.outbounds()[0].stream().unwrap().security()
    else {
        panic!("TLS expected");
    };
    assert!(prepared_client(tls.raw_client().unwrap()).is_ok());
}

#[test]
fn golang_raw_preparation_keeps_empty_and_explicit_alpn_without_tcp() {
    for alpn in [
        vec![],
        vec!["http/1.1"],
        vec!["h2"],
        vec!["custom-protocol"],
    ] {
        let expected = alpn
            .iter()
            .map(|value| value.as_bytes().to_vec())
            .collect::<Vec<_>>();
        let plan = weneed_config_adapter::parse_native_config_json(
            &serde_json::json!({
                "general": {"schema": {"major": 1, "minor": 0}},
                "inbound": [{
                    "tag": "in-socks",
                    "protocol": "socks",
                    "listen": {"address": "127.0.0.1", "port": 20002},
                    "settings": {"udpRelay": false}
                }],
                "outbound": [{
                    "tag": "out-tls",
                    "protocol": "vless",
                    "server": {"address": "edge.example", "port": 443},
                    "settings": {"uuid": "b831381d-6324-4d53-ad4f-8cda48b30811"},
                    "security": {
                        "type": "tls",
                        "settings": {
                            "serverName": "edge.example",
                            "fingerprint": "golang",
                            "alpn": alpn
                        }
                    }
                }],
                "route": {"final": "out-tls"}
            })
            .to_string(),
        )
        .unwrap();
        let weneed_config_adapter::StreamSecurityPlan::Tls(tls) =
            plan.outbounds()[0].stream().unwrap().security()
        else {
            panic!("TLS expected");
        };
        let config = prepared_client(tls.raw_client().unwrap()).unwrap();
        assert_eq!(config.alpn_protocols, expected);
        let mut connection = rustls::ClientConnection::new(
            config,
            ServerName::try_from("edge.example").unwrap(),
        )
        .unwrap();
        let mut wire = Vec::new();
        connection.write_tls(&mut wire).unwrap();
        let mut acceptor = rustls::server::Acceptor::default();
        acceptor.read_tls(&mut wire.as_slice()).unwrap();
        let accepted = acceptor.accept().unwrap().unwrap();
        assert_eq!(
            accepted
                .client_hello()
                .alpn()
                .map_or_else(Vec::new, |protocols| protocols.map(<[u8]>::to_vec).collect::<Vec<_>>()),
            expected
        );
    }
}

#[test]
fn material_read_is_bounded_and_errors_do_not_include_paths() {
    let files = MaterialDirectory::new();
    let empty = files.write("empty.pem", b"");
    let oversized = files.write("oversized.pem", &[0; 17]);
    assert_eq!(
        read_material(&empty, 16).unwrap_err(),
        RawTlsConfigError::EmptyMaterial
    );
    assert_eq!(
        read_material(&oversized, 16).unwrap_err(),
        RawTlsConfigError::MaterialLimit
    );
    assert_eq!(
        read_material("relative.pem", 16).unwrap_err(),
        RawTlsConfigError::InvalidMaterialPath
    );
    let missing = files
        .0
        .join("private-secret-name.pem")
        .to_string_lossy()
        .into_owned();
    let error = read_material(&missing, 16).unwrap_err();
    assert_eq!(error, RawTlsConfigError::MaterialRead);
    assert!(!error.to_string().contains("private-secret-name"));
}

#[test]
fn rejects_foreign_duplicate_and_unterminated_key_envelopes() {
    assert_eq!(
        pem_sections(
            b"-----BEGIN RSA PRIVATE KEY-----\nAA==\n-----END RSA PRIVATE KEY-----",
            "PRIVATE KEY",
            1
        ),
        Err(RawTlsConfigError::MalformedPem)
    );
    assert_eq!(
        pem_sections(b"-----BEGIN PRIVATE KEY-----\nAA==", "PRIVATE KEY", 1),
        Err(RawTlsConfigError::MalformedPem)
    );
    let key = "-----BEGIN PRIVATE KEY-----\nAA==\n-----END PRIVATE KEY-----\n";
    assert_eq!(
        pem_sections(key.repeat(2).as_bytes(), "PRIVATE KEY", 1),
        Err(RawTlsConfigError::MaterialLimit)
    );
}

#[test]
fn rejects_empty_and_invalid_certificate_material() {
    assert_eq!(
        certificates(b" \r\n", 16),
        Err(RawTlsConfigError::EmptyMaterial)
    );
    assert_eq!(
        certificates(
            b"-----BEGIN CERTIFICATE-----\n!notbase64!\n-----END CERTIFICATE-----",
            16
        ),
        Err(RawTlsConfigError::MalformedPem)
    );
    assert_eq!(
        certificates(b"unexpected text", 16),
        Err(RawTlsConfigError::MalformedPem)
    );
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "verifies AES hardware detection, TLS 1.2 whitelist enforcement, and TLS 1.3 cipher prioritization end-to-end"
)]
fn prioritize_chacha_switches_dynamically_on_aes_hw_and_respects_tls12_whitelist() {
    fn drive_handshake(
        server_cfg: Arc<ServerConfig>,
        client_cfg: Arc<rustls::ClientConfig>,
    ) -> rustls::CipherSuite {
        let sni = ServerName::try_from("chacha.example").unwrap();
        let mut client = rustls::ClientConnection::new(client_cfg, sni).unwrap();
        let mut server = rustls::ServerConnection::new(server_cfg).unwrap();
        let mut buf = Vec::new();
        while client.is_handshaking() || server.is_handshaking() {
            buf.clear();
            while client.wants_write() {
                client.write_tls(&mut buf).unwrap();
            }
            if !buf.is_empty() {
                let mut rd = std::io::Cursor::new(&buf);
                while usize::try_from(rd.position()).is_ok_and(|pos| pos < buf.len()) {
                    let n = server.read_tls(&mut rd).unwrap();
                    if n == 0 {
                        break;
                    }
                    server.process_new_packets().unwrap();
                }
            }
            buf.clear();
            while server.wants_write() {
                server.write_tls(&mut buf).unwrap();
            }
            if !buf.is_empty() {
                let mut rd = std::io::Cursor::new(&buf);
                while usize::try_from(rd.position()).is_ok_and(|pos| pos < buf.len()) {
                    let n = client.read_tls(&mut rd).unwrap();
                    if n == 0 {
                        break;
                    }
                    client.process_new_packets().unwrap();
                }
            }
        }
        server.negotiated_cipher_suite().unwrap().suite()
    }

    let cert = rcgen::generate_simple_self_signed(vec!["chacha.example".to_owned()]).unwrap();
    let cert_pem = String::from_utf8(pem("CERTIFICATE", cert.cert.der())).unwrap();
    let key_pem = String::from_utf8(pem(
        "PRIVATE KEY",
        cert.signing_key.serialize_der().as_slice(),
    ))
    .unwrap();
    let mut roots = rustls::RootCertStore::empty();
    roots.add(cert.cert.der().clone()).unwrap();

    // Build an AES-first TLS 1.2 + TLS 1.3 client.
    let aes_first_client = |versions: &'static [&'static rustls::SupportedProtocolVersion]| {
        rustls::crypto::with_aes_hardware_override(Some(true), || {
            Arc::new(
                rustls::ClientConfig::builder_with_provider(Arc::new(
                    rustls::crypto::aws_lc_rs::default_provider(),
                ))
                .with_protocol_versions(versions)
                .unwrap()
                .with_root_certificates(roots.clone())
                .with_no_client_auth(),
            )
        })
    };

    // 1. Positive: explicit TLS 1.2 whitelist containing both AES-GCM and ChaCha20 dynamically switches on hardware AES.
    let tls12_dual_cfg = serde_json::json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "inbound": [{
            "tag": "in-tls",
            "protocol": "trojan",
            "listen": {"address": "127.0.0.1", "port": 24431},
            "settings": {"users": [{"password": "pw"}]},
            "security": {
                "type": "tls",
                "settings": {
                    "minVersion": "1.2",
                    "maxVersion": "1.2",
                    "cipherSuites": [
                        "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256",
                        "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256"
                    ],
                    "certificates": [{"cert": cert_pem, "key": key_pem}]
                }
            }
        }],
        "outbound": [{"tag": "d", "protocol": "direct"}],
        "route": {"final": "d"}
    });
    let plan = weneed_config_adapter::parse_native_config_json(&tls12_dual_cfg.to_string()).unwrap();
    let weneed_config_adapter::StreamSecurityPlan::Tls(tls) =
        plan.inbounds()[0].stream().unwrap().security()
    else {
        panic!("expected TLS");
    };
    let srv_aes = rustls::crypto::with_aes_hardware_override(Some(true), || {
        prepared_server(tls.raw_server().unwrap()).unwrap()
    });
    let srv_no_aes = rustls::crypto::with_aes_hardware_override(Some(false), || {
        prepared_server(tls.raw_server().unwrap()).unwrap()
    });
    let cli_12 = aes_first_client(TLS12_ONLY);
    assert_eq!(
        drive_handshake(srv_aes, Arc::clone(&cli_12)),
        rustls::CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256
    );
    assert_eq!(
        drive_handshake(srv_no_aes, Arc::clone(&cli_12)),
        rustls::CipherSuite::TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256
    );

    // 2. Negative: explicit TLS 1.2 whitelist with ONLY AES-GCM must stay within whitelist even when aes_hw=false.
    let tls12_aes_only_cfg = serde_json::json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "inbound": [{
            "tag": "in-tls",
            "protocol": "trojan",
            "listen": {"address": "127.0.0.1", "port": 24432},
            "settings": {"users": [{"password": "pw"}]},
            "security": {
                "type": "tls",
                "settings": {
                    "minVersion": "1.2",
                    "maxVersion": "1.2",
                    "cipherSuites": ["TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256"],
                    "certificates": [{"cert": cert_pem, "key": key_pem}]
                }
            }
        }],
        "outbound": [{"tag": "d", "protocol": "direct"}],
        "route": {"final": "d"}
    });
    let aes_only_plan =
        weneed_config_adapter::parse_native_config_json(&tls12_aes_only_cfg.to_string()).unwrap();
    let weneed_config_adapter::StreamSecurityPlan::Tls(aes_only_tls) =
        aes_only_plan.inbounds()[0].stream().unwrap().security()
    else {
        panic!("expected TLS");
    };
    let srv_no_aes_whitelist = rustls::crypto::with_aes_hardware_override(Some(false), || {
        prepared_server(aes_only_tls.raw_server().unwrap()).unwrap()
    });
    assert_eq!(
        drive_handshake(srv_no_aes_whitelist, cli_12),
        rustls::CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256
    );
}
