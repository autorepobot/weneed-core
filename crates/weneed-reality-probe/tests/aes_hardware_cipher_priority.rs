// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Deterministic verification for hardware-AES cipher priority alignments and
//! dual-hardware server cipher selection (`ClientHello` wire layout + TLS 1.3/1.2).

use std::io::{Read, Write};
use std::sync::Arc;

use rcgen::{CertificateParams, ExtendedKeyUsagePurpose, KeyPair};
use rustls::client::{ClientHelloProfile, Resumption};
use rustls::crypto::{aws_lc_rs, current_aes_hardware_override, with_aes_hardware_override};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
use rustls::{
    CipherSuite, ClientConfig, ClientConnection, Error, NamedGroup, PeerIncompatible,
    ProtocolVersion, RootCertStore, ServerConfig, ServerConnection,
};

fn u16_at(bytes: &[u8], at: usize) -> u16 {
    u16::from_be_bytes([bytes[at], bytes[at + 1]])
}

fn is_grease_u16(val: u16) -> bool {
    (val & 0x0f0f) == 0x0a0a && (val >> 8) == (val & 0xff)
}

struct WireHelloSuites {
    cipher_suites: Vec<u16>,
    grease_ech_aead: Option<u16>,
}

fn decode_wire_client_hello(record: &[u8]) -> WireHelloSuites {
    assert!(record.len() > 45);
    assert!(matches!(&record[..3], &[22, 3, 1] | &[22, 3, 3]));
    let rec_len = usize::from(u16_at(record, 3));
    assert_eq!(rec_len + 5, record.len());
    let hello = &record[5..];
    assert_eq!(hello[0], 1);

    let sid_len = usize::from(hello[38]);
    let mut at = 39 + sid_len;
    let cs_bytes = usize::from(u16_at(hello, at));
    at += 2;
    let cipher_suites: Vec<u16> = hello[at..at + cs_bytes]
        .as_chunks::<2>()
        .0
        .iter()
        .map(|&[hi, lo]| u16::from_be_bytes([hi, lo]))
        .collect();
    at += cs_bytes;

    let cm_len = usize::from(hello[at]);
    at += 1 + cm_len;
    let exts_bytes = usize::from(u16_at(hello, at));
    at += 2;
    let exts_end = at + exts_bytes;

    let mut grease_ech_aead = None;
    while at < exts_end {
        let typ = u16_at(hello, at);
        let len = usize::from(u16_at(hello, at + 2));
        let payload = &hello[at + 4..at + 4 + len];
        if typ == 0xfe0d {
            assert_eq!(payload[0], 0, "expected outer GREASE ECH");
            grease_ech_aead = Some(u16_at(payload, 3));
        }
        at += 4 + len;
    }
    assert_eq!(at, exts_end);
    WireHelloSuites {
        cipher_suites,
        grease_ech_aead,
    }
}

fn emit_initial_hello_wire(conn: &mut ClientConnection) -> Vec<u8> {
    let mut wire = Vec::new();
    while conn.wants_write() {
        let n = conn.write_tls(&mut wire).unwrap();
        if n == 0 {
            break;
        }
    }
    wire
}

struct EcdsaCert {
    cert: CertificateDer<'static>,
    key_der: Vec<u8>,
    roots: RootCertStore,
}

fn ecdsa_cert(name: &str) -> EcdsaCert {
    let key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    let mut params = CertificateParams::new(vec![name.to_owned()]).unwrap();
    params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    let cert = CertificateDer::from(params.self_signed(&key).unwrap().der().to_vec());
    let mut roots = RootCertStore::empty();
    roots.add(cert.clone()).unwrap();
    EcdsaCert {
        cert,
        key_der: key.serialize_der(),
        roots,
    }
}

fn client_cfg_with_profile(
    profile: Option<ClientHelloProfile>,
    roots: RootCertStore,
    alpn: Vec<Vec<u8>>,
    versions: &[&'static rustls::SupportedProtocolVersion],
    aes_hw: bool,
) -> Arc<ClientConfig> {
    with_aes_hardware_override(Some(aes_hw), || {
        let provider = match profile {
            Some(ClientHelloProfile::Chrome133) => {
                Arc::new(aws_lc_rs::with_tls12_legacy(aws_lc_rs::default_provider()).unwrap())
            }
            Some(ClientHelloProfile::Firefox148 | ClientHelloProfile::Safari26_3) => {
                let mut selected =
                    aws_lc_rs::with_tls12_legacy(aws_lc_rs::default_provider()).unwrap();
                if selected
                    .kx_groups
                    .iter()
                    .all(|g| g.name() != NamedGroup::secp521r1)
                {
                    selected
                        .kx_groups
                        .push(aws_lc_rs::kx_group::SECP521R1);
                }
                Arc::new(selected)
            }
            Some(ClientHelloProfile::Golang1_26_8) => {
                Arc::new(aws_lc_rs::golang_1_26_8_provider().unwrap())
            }
            Some(ClientHelloProfile::Randomized) => Arc::new(aws_lc_rs::randomized_provider()),
            Some(other) => unreachable!("unhandled profile: {other:?}"),
            None => Arc::new(aws_lc_rs::default_provider()),
        };
        let mut cfg = ClientConfig::builder_with_provider(provider)
            .with_protocol_versions(versions)
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
        if let Some(p) = profile {
            cfg = cfg.with_client_hello_profile(p);
        }
        cfg.resumption = Resumption::disabled();
        cfg.alpn_protocols = alpn;
        Arc::new(cfg)
    })
}

fn server_cfg(
    cert: &EcdsaCert,
    versions: &[&'static rustls::SupportedProtocolVersion],
    aes_hw: bool,
) -> Arc<ServerConfig> {
    with_aes_hardware_override(Some(aes_hw), || {
        let cfg = ServerConfig::builder_with_provider(Arc::new(aws_lc_rs::default_provider()))
            .with_protocol_versions(versions)
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                vec![cert.cert.clone()],
                PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(cert.key_der.clone())),
            )
            .unwrap();
        Arc::new(cfg)
    })
}

fn drive_handshake(client: &mut ClientConnection, server: &mut ServerConnection) -> Result<(), Error> {
    for _ in 0..32 {
        let mut c2s = Vec::new();
        while client.wants_write() {
            let n = client.write_tls(&mut c2s).unwrap();
            if n == 0 {
                break;
            }
        }
        if !c2s.is_empty() {
            server.read_tls(&mut c2s.as_slice()).unwrap();
            server.process_new_packets()?;
        }
        let mut s2c = Vec::new();
        while server.wants_write() {
            let n = server.write_tls(&mut s2c).unwrap();
            if n == 0 {
                break;
            }
        }
        if !s2c.is_empty() {
            client.read_tls(&mut s2c.as_slice()).unwrap();
            client.process_new_packets()?;
        }
        if !client.is_handshaking() && !server.is_handshaking() {
            let payload = b"c223-aes-hw-roundtrip";
            client.writer().write_all(payload).unwrap();
            client.writer().flush().unwrap();
            let mut enc = Vec::new();
            while client.wants_write() {
                client.write_tls(&mut enc).unwrap();
            }
            server.read_tls(&mut enc.as_slice()).unwrap();
            server.process_new_packets()?;
            let mut got = vec![0u8; payload.len()];
            server.reader().read_exact(&mut got).unwrap();
            assert_eq!(got, payload);
            return Ok(());
        }
    }
    panic!("handshake did not finish");
}

#[test]
#[allow(clippy::too_many_lines, reason = "end-to-end matrix test verifies AES hardware override across profiles and cipher suites")]
fn rustls_default_and_raii_override_reorder_without_pruning() {
    assert_eq!(current_aes_hardware_override(), None);
    let _ = std::panic::catch_unwind(|| {
        with_aes_hardware_override(Some(false), || {
            assert_eq!(current_aes_hardware_override(), Some(false));
            panic!("verify RAII restore on unwind");
        });
    });
    assert_eq!(current_aes_hardware_override(), None);

    let cert = ecdsa_cert("rustls.hw.test");
    let versions = &[&rustls::version::TLS13, &rustls::version::TLS12];
    let name = ServerName::try_from("rustls.hw.test").unwrap();

    let cfg_aes = client_cfg_with_profile(None, cert.roots.clone(), Vec::new(), versions, true);
    let mut c_aes = ClientConnection::new(cfg_aes, name.clone()).unwrap();
    let w_aes = decode_wire_client_hello(&emit_initial_hello_wire(&mut c_aes));
    assert_eq!(
        w_aes.cipher_suites,
        vec![
            0x1302, 0x1301, 0x1303, 0xc02c, 0xc02b, 0xcca9, 0xc030, 0xc02f, 0xcca8, 0x00ff
        ]
    );

    let cfg_no_aes = client_cfg_with_profile(None, cert.roots.clone(), Vec::new(), versions, false);
    let mut c_no_aes = ClientConnection::new(cfg_no_aes, name.clone()).unwrap();
    let w_no_aes = decode_wire_client_hello(&emit_initial_hello_wire(&mut c_no_aes));
    assert_eq!(
        w_no_aes.cipher_suites,
        vec![
            0x1303, 0x1302, 0x1301, 0xcca9, 0xcca8, 0xc02c, 0xc02b, 0xc030, 0xc02f, 0x00ff
        ]
    );
    assert_eq!(w_aes.cipher_suites.len(), w_no_aes.cipher_suites.len());

    // Explicit TLS 1.2 order is preserved while TLS 1.3 puts ChaCha20 first under aes_hw=false.
    let mut explicit_provider = aws_lc_rs::default_provider();
    explicit_provider.cipher_suites.retain(|cs| {
        matches!(
            u16::from(cs.suite()),
            0x1301 | 0x1302 | 0x1303 | 0xc02c | 0xcca9
        )
    });
    let mut explicit_cfg = with_aes_hardware_override(Some(false), || {
        ClientConfig::builder_with_provider(Arc::new(explicit_provider))
            .with_protocol_versions(versions)
            .unwrap()
            .with_root_certificates(cert.roots.clone())
            .with_no_client_auth()
    });
    explicit_cfg.explicit_tls12_cipher_suites =
        Some(vec![CipherSuite::from(0xc02c), CipherSuite::from(0xcca9)]);
    let mut c_explicit = ClientConnection::new(Arc::new(explicit_cfg), name.clone()).unwrap();
    let w_explicit = decode_wire_client_hello(&emit_initial_hello_wire(&mut c_explicit));
    assert_eq!(
        w_explicit.cipher_suites,
        vec![0x1303, 0x1302, 0x1301, 0xc02c, 0xcca9, 0x00ff]
    );

    // HRR preserves exact ChaCha20-first cipher_suites even if constructed inside scoped override
    // and driven outside that thread-local scope.
    let mut hrr_provider = aws_lc_rs::default_provider();
    let mut hrr_srv_provider = aws_lc_rs::default_provider();
    hrr_provider
        .kx_groups
        .retain(|g| matches!(g.name(), NamedGroup::X25519 | NamedGroup::secp384r1));
    hrr_srv_provider
        .kx_groups
        .retain(|g| g.name() == NamedGroup::secp384r1);
    let mut hrr_client = with_aes_hardware_override(Some(false), || {
        let cfg = ClientConfig::builder_with_provider(Arc::new(hrr_provider))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_root_certificates(cert.roots.clone())
            .with_no_client_auth();
        ClientConnection::new(Arc::new(cfg), name).unwrap()
    });
    let hrr_srv_cfg = ServerConfig::builder_with_provider(Arc::new(hrr_srv_provider))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![cert.cert],
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(cert.key_der)),
        )
        .unwrap();
    let mut hrr_srv = ServerConnection::new(Arc::new(hrr_srv_cfg)).unwrap();
    let expected_hrr_suites = vec![
        0x1303, 0x1302, 0x1301, 0xcca9, 0xcca8, 0xc02c, 0xc02b, 0xc030, 0xc02f,
    ];
    let ch1 = emit_initial_hello_wire(&mut hrr_client);
    assert_eq!(decode_wire_client_hello(&ch1).cipher_suites, expected_hrr_suites);
    hrr_srv.read_tls(&mut ch1.as_slice()).unwrap();
    hrr_srv.process_new_packets().unwrap();
    let mut s2c = Vec::new();
    while hrr_srv.wants_write() {
        hrr_srv.write_tls(&mut s2c).unwrap();
    }
    hrr_client.read_tls(&mut s2c.as_slice()).unwrap();
    hrr_client.process_new_packets().unwrap();
    let mut ch2 = Vec::new();
    while hrr_client.wants_write() {
        hrr_client.write_tls(&mut ch2).unwrap();
    }
    let ch2_record = if ch2.starts_with(&[20, 3, 3, 0, 1, 1]) {
        &ch2[6..]
    } else {
        &ch2[..]
    };
    assert_eq!(
        decode_wire_client_hello(ch2_record).cipher_suites,
        expected_hrr_suites
    );
    hrr_srv.read_tls(&mut ch2.as_slice()).unwrap();
    hrr_srv.process_new_packets().unwrap();
    drive_handshake(&mut hrr_client, &mut hrr_srv).unwrap();
    assert_eq!(
        hrr_client.negotiated_cipher_suite().unwrap().suite(),
        CipherSuite::TLS13_CHACHA20_POLY1305_SHA256
    );
}

#[test]
fn chrome_three_way_linkage_and_firefox_safari_static_invariance() {
    let cert = ecdsa_cert("browser.hw.test");
    let versions = &[&rustls::version::TLS13, &rustls::version::TLS12];
    let alpn = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    let name = ServerName::try_from("browser.hw.test").unwrap();

    let chrome_aes_expected: Vec<u16> = vec![
        0x1301, 0x1302, 0x1303, 0xc02b, 0xc02f, 0xc02c, 0xc030, 0xcca9, 0xcca8, 0xc013, 0xc014,
        0x009c, 0x009d, 0x002f, 0x0035,
    ];
    let chrome_no_aes_expected: Vec<u16> = vec![
        0x1303, 0x1301, 0x1302, 0xcca9, 0xcca8, 0xc02b, 0xc02f, 0xc02c, 0xc030, 0xc013, 0xc014,
        0x009c, 0x009d, 0x002f, 0x0035,
    ];

    for aes_hw in [true, false] {
        let cfg = client_cfg_with_profile(
            Some(ClientHelloProfile::Chrome133),
            cert.roots.clone(),
            alpn.clone(),
            versions,
            aes_hw,
        );
        for _ in 0..32 {
            let mut conn = ClientConnection::new(Arc::clone(&cfg), name.clone()).unwrap();
            let decoded = decode_wire_client_hello(&emit_initial_hello_wire(&mut conn));
            assert!(is_grease_u16(decoded.cipher_suites[0]));
            assert_eq!(
                &decoded.cipher_suites[1..],
                if aes_hw {
                    chrome_aes_expected.as_slice()
                } else {
                    chrome_no_aes_expected.as_slice()
                }
            );
            assert_eq!(
                decoded.grease_ech_aead,
                Some(if aes_hw { 0x0001 } else { 0x0003 }),
                "Chrome GREASE ECH HPKE AEAD must track aes_hw={aes_hw}"
            );
        }
    }

    // Firefox 148 & Safari 26.3 keep strictly static cipher order under aes_hw=false.
    let firefox_expected: Vec<u16> = vec![
        0x1301, 0x1303, 0x1302, 0xc02b, 0xc02f, 0xcca9, 0xcca8, 0xc02c, 0xc030, 0xc00a, 0xc009,
        0xc013, 0xc014, 0x009c, 0x009d, 0x002f, 0x0035,
    ];
    let safari_expected: Vec<u16> = vec![
        0x1302, 0x1303, 0x1301, 0xc02c, 0xc02b, 0xcca9, 0xc030, 0xc02f, 0xcca8, 0xc00a, 0xc009,
        0xc014, 0xc013, 0x009d, 0x009c, 0x0035, 0x002f, 0xc008, 0xc012, 0x000a,
    ];
    for aes_hw in [true, false] {
        let ff_cfg = client_cfg_with_profile(
            Some(ClientHelloProfile::Firefox148),
            cert.roots.clone(),
            alpn.clone(),
            versions,
            aes_hw,
        );
        let mut ff_conn = ClientConnection::new(ff_cfg, name.clone()).unwrap();
        let ff = decode_wire_client_hello(&emit_initial_hello_wire(&mut ff_conn));
        assert_eq!(ff.cipher_suites, firefox_expected);

        let sf_cfg = client_cfg_with_profile(
            Some(ClientHelloProfile::Safari26_3),
            cert.roots.clone(),
            alpn.clone(),
            versions,
            aes_hw,
        );
        let mut sf_conn = ClientConnection::new(sf_cfg, name.clone()).unwrap();
        let sf = decode_wire_client_hello(&emit_initial_hello_wire(&mut sf_conn));
        assert!(is_grease_u16(sf.cipher_suites[0]));
        assert_eq!(&sf.cipher_suites[1..], safari_expected.as_slice());
    }
}

#[derive(Clone, Copy)]
enum ClientCase {
    Aes,
    Chacha,
    GreaseAes,
    GreaseChacha,
}

impl ClientCase {
    fn build(self, roots: RootCertStore) -> Arc<ClientConfig> {
        let versions = &[&rustls::version::TLS13, &rustls::version::TLS12];
        match self {
            Self::Aes => client_cfg_with_profile(None, roots, Vec::new(), versions, true),
            Self::Chacha => client_cfg_with_profile(None, roots, Vec::new(), versions, false),
            Self::GreaseAes => client_cfg_with_profile(
                Some(ClientHelloProfile::Chrome133),
                roots,
                vec![b"h2".to_vec(), b"http/1.1".to_vec()],
                versions,
                true,
            ),
            Self::GreaseChacha => client_cfg_with_profile(
                Some(ClientHelloProfile::Chrome133),
                roots,
                vec![b"h2".to_vec(), b"http/1.1".to_vec()],
                versions,
                false,
            ),
        }
    }

    fn expected_tls13(self, server_aes_hw: bool) -> CipherSuite {
        match (server_aes_hw, self) {
            (true, Self::Aes) => CipherSuite::TLS13_AES_256_GCM_SHA384,
            (true, Self::GreaseAes) => CipherSuite::TLS13_AES_128_GCM_SHA256,
            _ => CipherSuite::TLS13_CHACHA20_POLY1305_SHA256,
        }
    }

    fn expected_tls12(self, server_aes_hw: bool) -> CipherSuite {
        match (server_aes_hw, self) {
            (true, Self::Aes) => CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
            (true, Self::GreaseAes) => CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
            _ => CipherSuite::TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
        }
    }
}

#[test]
fn server_dual_hardware_matrix_tls13_tls12_fallback_and_legacy_rejection() {
    let cert = ecdsa_cert("server.matrix.test");
    let name = ServerName::try_from("server.matrix.test").unwrap();
    let cases = [
        ClientCase::Aes,
        ClientCase::Chacha,
        ClientCase::GreaseAes,
        ClientCase::GreaseChacha,
    ];

    for server_aes_hw in [true, false] {
        let srv13_cfg = server_cfg(&cert, &[&rustls::version::TLS13], server_aes_hw);
        let srv12_cfg = server_cfg(&cert, &[&rustls::version::TLS12], server_aes_hw);

        for case in cases {
            let cli_cfg = case.build(cert.roots.clone());

            let mut c13 = ClientConnection::new(Arc::clone(&cli_cfg), name.clone()).unwrap();
            let mut s13 = ServerConnection::new(Arc::clone(&srv13_cfg)).unwrap();
            drive_handshake(&mut c13, &mut s13).unwrap();
            assert_eq!(s13.protocol_version(), Some(ProtocolVersion::TLSv1_3));
            assert_eq!(
                s13.negotiated_cipher_suite().unwrap().suite(),
                case.expected_tls13(server_aes_hw)
            );
            assert_eq!(
                c13.negotiated_cipher_suite().unwrap().suite(),
                case.expected_tls13(server_aes_hw)
            );

            let mut c12 = ClientConnection::new(Arc::clone(&cli_cfg), name.clone()).unwrap();
            let mut s12 = ServerConnection::new(Arc::clone(&srv12_cfg)).unwrap();
            drive_handshake(&mut c12, &mut s12).unwrap();
            assert_eq!(s12.protocol_version(), Some(ProtocolVersion::TLSv1_2));
            assert_eq!(
                s12.negotiated_cipher_suite().unwrap().suite(),
                case.expected_tls12(server_aes_hw)
            );
            assert_eq!(
                c12.negotiated_cipher_suite().unwrap().suite(),
                case.expected_tls12(server_aes_hw)
            );
        }

        // Reject legacy static-RSA / 3DES / CBC-only clients under both server AES modes.
        let mut legacy_provider = aws_lc_rs::tls12_legacy_compatibility_provider().unwrap();
        legacy_provider.cipher_suites.retain(|cs| {
            matches!(
                u16::from(cs.suite()),
                0x002f | 0x0035 | 0x000a | 0xc009 | 0xc00a | 0xc013 | 0xc014
            )
        });
        let legacy_cli_cfg = Arc::new(
            ClientConfig::builder_with_provider(Arc::new(legacy_provider))
                .with_protocol_versions(&[&rustls::version::TLS12])
                .unwrap()
                .with_root_certificates(cert.roots.clone())
                .with_no_client_auth(),
        );
        let mut legacy_cli = ClientConnection::new(legacy_cli_cfg, name.clone()).unwrap();
        let mut srv12 = ServerConnection::new(Arc::clone(&srv12_cfg)).unwrap();
        let err = drive_handshake(&mut legacy_cli, &mut srv12).unwrap_err();
        assert_eq!(
            err,
            Error::PeerIncompatible(PeerIncompatible::NoCipherSuitesInCommon)
        );
    }

    // Client offering only AES-GCM still connects cleanly when server_aes_hw = false.
    let mut aes_only_provider = aws_lc_rs::default_provider();
    aes_only_provider
        .cipher_suites
        .retain(|cs| matches!(u16::from(cs.suite()), 0x1301 | 0x1302));
    let aes_only_cfg = Arc::new(
        ClientConfig::builder_with_provider(Arc::new(aes_only_provider))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_root_certificates(cert.roots.clone())
            .with_no_client_auth(),
    );
    let mut c = ClientConnection::new(aes_only_cfg, name).unwrap();
    let srv_no_aes = server_cfg(&cert, &[&rustls::version::TLS13], false);
    let mut s = ServerConnection::new(srv_no_aes).unwrap();
    drive_handshake(&mut c, &mut s).unwrap();
    assert_eq!(
        s.negotiated_cipher_suite().unwrap().suite(),
        CipherSuite::TLS13_AES_256_GCM_SHA384
    );
}
