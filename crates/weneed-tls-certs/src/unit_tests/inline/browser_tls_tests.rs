// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::*;

fn config() -> ClientConfig {
    config_with_provider(rustls::crypto::aws_lc_rs::default_provider())
}

fn config_with_provider(provider: CryptoProvider) -> ClientConfig {
    ClientConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])
        .unwrap()
        .with_root_certificates(rustls::RootCertStore::empty())
        .with_no_client_auth()
}

#[test]
fn cbc_capability_is_profile_opt_in_without_replacing_default_policies() {
    let original = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    assert!(Arc::ptr_eq(
        &provider(Arc::clone(&original), None).unwrap(),
        &original
    ));
    for fingerprint in [
        BrowserFingerprint::Chrome133,
        BrowserFingerprint::Firefox148,
        BrowserFingerprint::Safari26_3,
        BrowserFingerprint::Golang1_26_8,
    ] {
        let selected = provider(Arc::clone(&original), Some(fingerprint)).unwrap();
        assert_eq!(
            &selected.cipher_suites[..original.cipher_suites.len()],
            original.cipher_suites
        );
        assert_eq!(
            selected.cipher_suites.len(),
            original.cipher_suites.len()
                + if fingerprint == BrowserFingerprint::Golang1_26_8 {
                    4
                } else {
                    10
                }
        );
        let legacy = [0x009c, 0x009d, 0x002f, 0x0035, 0xc012, 0x000a];
        for id in legacy {
            let implemented = selected
                .cipher_suites
                .iter()
                .any(|suite| u16::from(suite.suite()) == id);
            assert_eq!(
                implemented,
                fingerprint != BrowserFingerprint::Golang1_26_8
            );
        }
        assert!(std::ptr::eq(selected.secure_random, original.secure_random));
        assert!(std::ptr::eq(selected.key_provider, original.key_provider));
        assert!(std::ptr::eq(
            selected.signature_verification_algorithms.all,
            original.signature_verification_algorithms.all
        ));
        assert!(std::ptr::eq(
            selected.signature_verification_algorithms.mapping,
            original.signature_verification_algorithms.mapping
        ));
        if matches!(
            fingerprint,
            BrowserFingerprint::Firefox148 | BrowserFingerprint::Safari26_3
        ) {
            assert_eq!(selected.kx_groups.len(), original.kx_groups.len() + 1);
            for (selected, original) in selected.kx_groups.iter().zip(&original.kx_groups) {
                assert!(std::ptr::eq(*selected, *original));
            }
            assert_eq!(
                selected.kx_groups.last().unwrap().name(),
                rustls::NamedGroup::secp521r1
            );
        } else if fingerprint == BrowserFingerprint::Chrome133 {
            assert_eq!(
                selected
                    .kx_groups
                    .iter()
                    .map(|g| g.name())
                    .collect::<Vec<_>>(),
                original
                    .kx_groups
                    .iter()
                    .map(|g| g.name())
                    .collect::<Vec<_>>()
            );
        }
    }
}

#[test]
fn firefox_safari_preserve_an_existing_p521_implementation_and_order() {
    let mut custom = rustls::crypto::aws_lc_rs::default_provider();
    custom
        .kx_groups
        .insert(1, rustls::crypto::aws_lc_rs::kx_group::SECP521R1);
    let original = Arc::new(custom);
    for fingerprint in [
        BrowserFingerprint::Firefox148,
        BrowserFingerprint::Safari26_3,
    ] {
        let selected = provider(Arc::clone(&original), Some(fingerprint)).unwrap();
        assert_eq!(selected.kx_groups.len(), original.kx_groups.len());
        for (selected, original) in selected.kx_groups.iter().zip(&original.kx_groups) {
            assert!(std::ptr::eq(*selected, *original));
        }
    }
}

#[test]
fn all_factories_share_profile_mapping_and_transport_specific_alpn() {
    for fingerprint in [
        BrowserFingerprint::Chrome133,
        BrowserFingerprint::Firefox148,
        BrowserFingerprint::Safari26_3,
    ] {
        for http1_only in [false, true] {
            let config = Arc::new(apply(config(), Some(fingerprint), http1_only));
            assert_eq!(
                config.alpn_protocols,
                if http1_only {
                    vec![b"http/1.1".to_vec()]
                } else {
                    vec![b"h2".to_vec(), b"http/1.1".to_vec()]
                }
            );
            assert!(!config.enable_early_data);
            // Exercise rustls' real profile validation and ClientHello
            // construction, including every required provider key share.
            let mut connection = rustls::ClientConnection::new(
                config,
                rustls::pki_types::ServerName::try_from("edge.example").unwrap(),
            )
            .unwrap();
            let mut wire = Vec::new();
            connection.write_tls(&mut wire).unwrap();
            assert_ne!(wire, b"");
        }
    }
    let plain = apply(config(), None, false);
    assert_eq!(plain.alpn_protocols, Vec::<Vec<u8>>::new());
}

#[test]
fn golang_preserves_raw_and_transport_alpn_instead_of_browser_defaults() {
    assert_eq!(
        profile(BrowserFingerprint::Golang1_26_8),
        ClientHelloProfile::Golang1_26_8
    );
    for alpn in [
        vec![],
        vec![b"http/1.1".to_vec()],
        vec![b"h2".to_vec()],
        vec![b"h2".to_vec(), b"http/1.1".to_vec()],
        vec![b"custom-protocol".to_vec()],
    ] {
        for http1_only in [false, true] {
            let mut configured = config_with_provider(
                rustls::crypto::aws_lc_rs::golang_1_26_8_provider().unwrap(),
            );
            configured.alpn_protocols.clone_from(&alpn);
            let config = Arc::new(apply(
                configured,
                Some(BrowserFingerprint::Golang1_26_8),
                http1_only,
            ));
            assert_eq!(config.alpn_protocols, alpn);
            assert!(!config.enable_early_data);
            let mut connection = rustls::ClientConnection::new(
                config,
                rustls::pki_types::ServerName::try_from("edge.example").unwrap(),
            )
            .unwrap();
            let mut wire = Vec::new();
            connection.write_tls(&mut wire).unwrap();
            assert_ne!(wire, b"");
            let mut acceptor = rustls::server::Acceptor::default();
            acceptor.read_tls(&mut wire.as_slice()).unwrap();
            let accepted = acceptor.accept().unwrap().unwrap();
            let offered = accepted
                .client_hello()
                .alpn()
                .map_or_else(Vec::new, Iterator::collect::<Vec<_>>);
            assert_eq!(offered, alpn.iter().map(Vec::as_slice).collect::<Vec<_>>());
        }
    }
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "end-to-end test verifies randomized provider pointer identity, override rejections, and wire ALPN preservation together"
)]
fn randomized_preserves_caller_alpn_provider_pointers_and_overrides() {
    assert_eq!(
        profile(BrowserFingerprint::Randomized),
        ClientHelloProfile::Randomized
    );
    let original = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let selected = provider(Arc::clone(&original), Some(BrowserFingerprint::Randomized)).unwrap();
    assert!(std::ptr::eq(selected.secure_random, original.secure_random));
    assert!(std::ptr::eq(selected.key_provider, original.key_provider));
    assert!(std::ptr::eq(
        selected.signature_verification_algorithms.all,
        original.signature_verification_algorithms.all
    ));
    assert_eq!(
        selected.cipher_suites.len(),
        original.cipher_suites.len()
    );
    for (selected_cs, original_cs) in selected.cipher_suites.iter().zip(&original.cipher_suites) {
        assert_eq!(selected_cs.suite(), original_cs.suite());
    }
    for disallowed in [0xc009_u16, 0xc00a, 0xc013, 0xc014, 0x009c, 0x009d, 0x002f, 0x0035, 0xc012, 0x000a] {
        assert!(
            selected
                .cipher_suites
                .iter()
                .all(|cs| u16::from(cs.suite()) != disallowed),
            "randomized provider must not mount legacy/CBC suite 0x{disallowed:04x}"
        );
    }
    assert!(provider_with_overrides(
        &original,
        Some(BrowserFingerprint::Randomized),
        false,
        None,
        Some(&[Tls12CipherSuite::TlsEcdheRsaWithAes128CbcSha]),
    ).is_err());
    assert!(provider_with_overrides(
        &original,
        Some(BrowserFingerprint::Randomized),
        false,
        None,
        Some(&[Tls12CipherSuite::TlsRsaWithAes128GcmSha256]),
    ).is_err());
    // All 9 modern groups (including SecP384r1MLKEM1024 and pure ML-KEM) are permitted under randomized profiles.
    for fp in [
        BrowserFingerprint::Randomized,
        BrowserFingerprint::RandomizedStrongShare,
    ] {
        assert_eq!(
            profile(fp),
            if fp == BrowserFingerprint::Randomized {
                ClientHelloProfile::Randomized
            } else {
                ClientHelloProfile::RandomizedStrongShare
            }
        );
        let with_9 = provider_with_overrides(
            &original,
            Some(fp),
            false,
            Some(&[
                TlsKeyExchangeGroup::SecP384r1MLKEM1024,
                TlsKeyExchangeGroup::Mlkem1024,
                TlsKeyExchangeGroup::Mlkem768,
            ]),
            None,
        )
        .expect("randomized profiles must permit all 9 modern groups");
        let names: Vec<rustls::NamedGroup> = with_9.kx_groups.iter().map(|g| g.name()).collect();
        assert!(names.contains(&rustls::NamedGroup::secp384r1MLKEM1024));
        assert!(names.contains(&rustls::NamedGroup::MLKEM1024));
        assert!(names.contains(&rustls::NamedGroup::MLKEM768));
    }
    for alpn in [
        vec![],
        vec![b"http/1.1".to_vec()],
        vec![b"h2".to_vec()],
        vec![b"h2".to_vec(), b"http/1.1".to_vec()],
    ] {
        for http1_only in [false, true] {
            let mut configured = config_with_provider((*selected).clone());
            configured.alpn_protocols.clone_from(&alpn);
            let config = Arc::new(apply(
                configured,
                Some(BrowserFingerprint::Randomized),
                http1_only,
            ));
            assert_eq!(config.alpn_protocols, alpn);
            let mut connection = rustls::ClientConnection::new(
                config,
                rustls::pki_types::ServerName::try_from("randomized.example").unwrap(),
            )
            .unwrap();
            let mut wire = Vec::new();
            connection.write_tls(&mut wire).unwrap();
            let mut acceptor = rustls::server::Acceptor::default();
            acceptor.read_tls(&mut wire.as_slice()).unwrap();
            let accepted = acceptor.accept().unwrap().unwrap();
            let offered = accepted
                .client_hello()
                .alpn()
                .map_or_else(Vec::new, Iterator::collect::<Vec<_>>);
            assert_eq!(offered, alpn.iter().map(Vec::as_slice).collect::<Vec<_>>());
        }
    }

    // Verify legacy TLS 1.2 cipher upgrade + native "rustls" PQ stripping and overrides.
    let legacy = [Tls12CipherSuite::TlsRsaWithAes128GcmSha256];
    let groups = [
        TlsKeyExchangeGroup::X25519MLKEM768,
        TlsKeyExchangeGroup::P256,
    ];
    let rustls_overridden = provider_with_overrides(
        &original,
        None,
        true,
        Some(&groups),
        Some(&legacy),
    )
    .unwrap();
    assert_eq!(
        rustls_overridden
            .kx_groups
            .iter()
            .map(|g| g.name())
            .collect::<Vec<_>>(),
        vec![rustls::NamedGroup::secp256r1]
    );
    assert!(
        rustls_overridden
            .cipher_suites
            .iter()
            .any(|cs| u16::from(cs.suite()) == 0x009c)
    );
    assert!(
        rustls_overridden
            .cipher_suites
            .iter()
            .any(|cs| matches!(cs, rustls::SupportedCipherSuite::Tls13(_)))
    );
}

fn parse_wire_client_hello_extensions(record: &[u8]) -> Vec<(u16, Vec<u8>)> {
    assert!(record.len() >= 9 && record[0] == 22 && record[5] == 1);
    let hs_len = ((record[6] as usize) << 16) | ((record[7] as usize) << 8) | (record[8] as usize);
    let body = &record[9..9 + hs_len];
    let mut p = 2 + 32; // version + random
    let sid_len = usize::from(body[p]);
    p += 1 + sid_len;
    let cs_len = usize::from(u16::from_be_bytes([body[p], body[p + 1]]));
    p += 2 + cs_len;
    let comp_len = usize::from(body[p]);
    p += 1 + comp_len;
    let ext_len = usize::from(u16::from_be_bytes([body[p], body[p + 1]]));
    p += 2;
    let end = p + ext_len;
    let mut out = Vec::new();
    while p < end {
        let ty = u16::from_be_bytes([body[p], body[p + 1]]);
        let len = usize::from(u16::from_be_bytes([body[p + 2], body[p + 3]]));
        p += 4;
        out.push((ty, body[p..p + len].to_vec()));
        p += len;
    }
    out
}

fn is_grease_u16(value: u16) -> bool {
    (value & 0x0f0f) == 0x0a0a && (value >> 8) == (value & 0xff)
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "matrix test verifies Chrome/Firefox/Safari wire ClientHello extensions across four ALPN shapes"
)]
fn fixed_browser_profiles_preserve_explicit_alpn_and_gate_chrome_alps() {
    let base_provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let alpn_cases: [(&str, Vec<Vec<u8>>); 4] = [
        ("dual", vec![b"h2".to_vec(), b"http/1.1".to_vec()]),
        ("h2-only", vec![b"h2".to_vec()]),
        ("h1-only", vec![b"http/1.1".to_vec()]),
        ("empty", vec![]),
    ];
    for fp in [
        BrowserFingerprint::Chrome133,
        BrowserFingerprint::Firefox148,
        BrowserFingerprint::Safari26_3,
    ] {
        let prov = provider(Arc::clone(&base_provider), Some(fp)).unwrap();
        for (label, alpn) in &alpn_cases {
            // 1. apply_native: preserves exact caller ALPN (including ["h2"] and []) AND browser profile.
            let mut native_cfg = config_with_provider((*prov).clone());
            native_cfg.alpn_protocols.clone_from(alpn);
            let native_cfg = Arc::new(apply_native(native_cfg, Some(fp), false, true).unwrap());
            assert_eq!(&native_cfg.alpn_protocols, alpn, "{fp:?}/{label} apply_native ALPN");

            let mut conn = rustls::ClientConnection::new(
                Arc::clone(&native_cfg),
                rustls::pki_types::ServerName::try_from("edge.example").unwrap(),
            )
            .unwrap();
            let mut wire = Vec::new();
            conn.write_tls(&mut wire).unwrap();

            let mut acceptor = rustls::server::Acceptor::default();
            acceptor.read_tls(&mut wire.as_slice()).unwrap();
            let accepted = acceptor.accept().unwrap().unwrap();
            let offered = accepted
                .client_hello()
                .alpn()
                .map_or_else(Vec::new, Iterator::collect::<Vec<_>>);
            assert_eq!(
                offered,
                alpn.iter().map(Vec::as_slice).collect::<Vec<_>>(),
                "{fp:?}/{label} apply_native wire ALPN"
            );

            let exts = parse_wire_client_hello_extensions(&wire);
            let ext_ids: Vec<u16> = exts.iter().map(|(id, _)| *id).collect();
            let has_h2 = alpn.iter().any(|p| p.as_slice() == b"h2");
            match fp {
                BrowserFingerprint::Chrome133 => {
                    assert!(
                        is_grease_u16(*ext_ids.first().unwrap())
                            && is_grease_u16(*ext_ids.last().unwrap()),
                        "{fp:?}/{label}: Chrome GREASE bookends missing: {ext_ids:?}"
                    );
                    let alps = exts.iter().find(|(id, _)| *id == 0x44cd).map(|(_, v)| v.as_slice());
                    assert_eq!(
                        alps,
                        has_h2.then_some(&[0x00, 0x03, 0x02, b'h', b'2'][..]),
                        "{fp:?}/{label}: Chrome P0-01 ALPS gating mismatch"
                    );
                }
                BrowserFingerprint::Firefox148 => {
                    assert!(
                        ext_ids.contains(&28) && ext_ids.contains(&34),
                        "{fp:?}/{label}: Firefox profile lost (missing 28/34): {ext_ids:?}"
                    );
                    assert!(!ext_ids.contains(&0x44cd), "{fp:?}/{label}: Firefox must not send ALPS");
                }
                BrowserFingerprint::Safari26_3 => {
                    assert!(
                        is_grease_u16(*ext_ids.first().unwrap()),
                        "{fp:?}/{label}: Safari GREASE missing: {ext_ids:?}"
                    );
                    assert!(!ext_ids.contains(&0x44cd), "{fp:?}/{label}: Safari must not send ALPS");
                    assert!(!ext_ids.contains(&28), "{fp:?}/{label}: Safari must not send RSL 28");
                }
                _ => unreachable!(),
            }

            // 2. apply: preserves non-empty explicit ALPN (["h2"], ["http/1.1"], dual) while
            // keeping frozen dual default when caller ALPN was empty.
            let mut legacy_cfg = config_with_provider((*prov).clone());
            legacy_cfg.alpn_protocols.clone_from(alpn);
            let legacy_cfg = Arc::new(apply(legacy_cfg, Some(fp), false));
            let expected_legacy_alpn = if alpn.is_empty() {
                vec![b"h2".to_vec(), b"http/1.1".to_vec()]
            } else {
                alpn.clone()
            };
            assert_eq!(
                legacy_cfg.alpn_protocols, expected_legacy_alpn,
                "{fp:?}/{label} apply ALPN"
            );
            let mut conn2 = rustls::ClientConnection::new(
                legacy_cfg,
                rustls::pki_types::ServerName::try_from("edge.example").unwrap(),
            )
            .unwrap();
            let mut wire2 = Vec::new();
            conn2.write_tls(&mut wire2).unwrap();
            let exts2 = parse_wire_client_hello_extensions(&wire2);
            if fp == BrowserFingerprint::Chrome133 {
                let expected_h2 = expected_legacy_alpn.iter().any(|p| p.as_slice() == b"h2");
                assert_eq!(
                    exts2.iter().any(|(id, _)| *id == 0x44cd),
                    expected_h2,
                    "{fp:?}/{label} apply ALPS gating"
                );
            }
        }
    }
}

#[test]
fn tls12_only_fails_closed_for_frozen_fingerprints_and_preserves_randomized_and_rustls() {
    let base_provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let build_tls12_cfg = |prov: Arc<CryptoProvider>| {
        ClientConfig::builder_with_provider(prov)
            .with_protocol_versions(&[&rustls::version::TLS12])
            .unwrap()
            .with_root_certificates(rustls::RootCertStore::empty())
            .with_no_client_auth()
    };

    // Frozen templates MUST fail closed on TLS 1.2-only instead of silently falling back to rustls.
    for fp in [
        BrowserFingerprint::Chrome133,
        BrowserFingerprint::Firefox148,
        BrowserFingerprint::Safari26_3,
        BrowserFingerprint::Golang1_26_8,
    ] {
        let prov = provider(Arc::clone(&base_provider), Some(fp)).unwrap();
        let cfg = build_tls12_cfg(prov);
        let err = apply_native(cfg, Some(fp), false, false)
            .expect_err("frozen fingerprint on TLS 1.2-only must fail closed");
        assert!(
            err.to_string().contains("TLS 1.3"),
            "unexpected error for {fp:?}: {err}"
        );
    }

    // Native rustls (None), Randomized, and RandomizedStrongShare MUST still work on TLS 1.2-only.
    for fp in [
        None,
        Some(BrowserFingerprint::Randomized),
        Some(BrowserFingerprint::RandomizedStrongShare),
    ] {
        let prov = provider(Arc::clone(&base_provider), fp).unwrap();
        let cfg = build_tls12_cfg(prov);
        let built = Arc::new(
            apply_native(cfg, fp, false, false)
                .expect("rustls / randomized must succeed on TLS 1.2-only"),
        );
        let mut conn = rustls::ClientConnection::new(
            built,
            rustls::pki_types::ServerName::try_from("tls12.example").unwrap(),
        )
        .unwrap();
        let mut wire = Vec::new();
        conn.write_tls(&mut wire).unwrap();
        assert!(!wire.is_empty(), "empty TLS 1.2 ClientHello for {fp:?}");
        // Verify supported_versions (ext 43) is NOT advertising TLS 1.3 (0x0304).
        let exts = parse_wire_client_hello_extensions(&wire);
        if let Some((_, sv)) = exts.iter().find(|(id, _)| *id == 43) {
            assert!(
                !sv.windows(2).any(|w| w == [0x03, 0x04]),
                "TLS 1.2-only ClientHello must not advertise TLS 1.3 for {fp:?}"
            );
        }
    }
}

fn drive_tls_pair(
    client: &mut rustls::ClientConnection,
    server: &mut rustls::ServerConnection,
) {
    let mut c2s = Vec::new();
    let mut s2c = Vec::new();
    for _ in 0..32 {
        c2s.clear();
        while client.wants_write() {
            client.write_tls(&mut c2s).expect("client write_tls");
        }
        if !c2s.is_empty() {
            let mut slice = c2s.as_slice();
            while !slice.is_empty() {
                server.read_tls(&mut slice).expect("server read_tls");
                server.process_new_packets().expect("server process");
            }
        }
        s2c.clear();
        while server.wants_write() {
            server.write_tls(&mut s2c).expect("server write_tls");
        }
        if !s2c.is_empty() {
            let mut slice = s2c.as_slice();
            while !slice.is_empty() {
                client.read_tls(&mut slice).expect("client read_tls");
                client.process_new_packets().expect("client process");
            }
        }
        if !client.is_handshaking() && !server.is_handshaking() {
            return;
        }
    }
    panic!("TLS handshake failed to complete within 32 flights");
}

fn test_der_to_pem(label: &str, der: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut b64 = String::with_capacity(der.len().div_ceil(3) * 4);
    for chunk in der.chunks(3) {
        let b0 = usize::from(chunk[0]);
        let b1 = chunk.get(1).copied().map(usize::from);
        let b2 = chunk.get(2).copied().map(usize::from);
        b64.push(TABLE[b0 >> 2] as char);
        b64.push(TABLE[((b0 & 0x03) << 4) | (b1.unwrap_or(0) >> 4)] as char);
        b64.push(b1.map_or('=', |v| {
            TABLE[((v & 0x0f) << 2) | (b2.unwrap_or(0) >> 6)] as char
        }));
        b64.push(b2.map_or('=', |v| TABLE[v & 0x3f] as char));
    }
    let mut pem = String::with_capacity(b64.len() + 64);
    pem.push_str("-----BEGIN ");
    pem.push_str(label);
    pem.push_str("-----\n");
    for chunk in b64.as_bytes().chunks(64) {
        pem.push_str(std::str::from_utf8(chunk).expect("ascii"));
        pem.push('\n');
    }
    pem.push_str("-----END ");
    pem.push_str(label);
    pem.push_str("-----\n");
    pem
}

fn generate_kx_test_identity() -> (String, String, Arc<rustls::RootCertStore>) {
    let cert = rcgen::generate_simple_self_signed(vec!["kx.example".to_owned()])
        .expect("generate self-signed cert");
    let cert_pem = test_der_to_pem("CERTIFICATE", cert.cert.der().as_ref());
    let key_pem = test_der_to_pem("PRIVATE KEY", &cert.signing_key.serialize_der());
    let mut roots = rustls::RootCertStore::empty();
    roots.add(cert.cert.der().clone()).expect("add root");
    (cert_pem, key_pem, Arc::new(roots))
}

fn parse_kx_server_plan(settings: &serde_json::Value) -> weneed_config_adapter::RawTlsServerPlan {
    let doc = serde_json::json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "inbound": [{
            "tag": "vless-in",
            "protocol": "vless",
            "listen": {"address": "127.0.0.1", "port": 1443},
            "security": {"type": "tls", "settings": settings},
            "settings": {"users": [{"uuid": "11111111-2222-3333-4444-555555555555"}]}
        }],
        "outbound": [{"tag": "direct", "protocol": "direct"}],
        "route": {"final": "direct"}
    });
    let parsed = weneed_config_adapter::parse_native_config_json(&doc.to_string())
        .expect("parse server config");
    let weneed_config_adapter::StreamSecurityPlan::Tls(tls) =
        parsed.inbounds()[0].stream().expect("stream").security()
    else {
        panic!("expected TLS inbound");
    };
    tls.raw_server().expect("raw server plan").clone()
}

fn run_kx_handshake(
    srv: Arc<rustls::ServerConfig>,
    roots: &Arc<rustls::RootCertStore>,
    client_groups: &[rustls::NamedGroup],
    tls12_only: bool,
) -> (rustls::NamedGroup, rustls::HandshakeKind) {
    let mut cli_prov = rustls::crypto::aws_lc_rs::default_provider();
    cli_prov.kx_groups = client_groups
        .iter()
        .map(|&g| aws_kx_group_for_name(g).expect("kx group"))
        .collect();
    let versions: &[&rustls::SupportedProtocolVersion] = if tls12_only {
        &[&rustls::version::TLS12]
    } else {
        &[&rustls::version::TLS13]
    };
    let cli_cfg = Arc::new(
        ClientConfig::builder_with_provider(Arc::new(cli_prov))
            .with_protocol_versions(versions)
            .expect("client versions")
            .with_root_certificates(Arc::clone(roots))
            .with_no_client_auth(),
    );
    let mut cli = rustls::ClientConnection::new(
        cli_cfg,
        rustls::pki_types::ServerName::try_from("kx.example").expect("sni"),
    )
    .expect("client conn");
    let mut srv_conn = rustls::ServerConnection::new(srv).expect("server conn");
    drive_tls_pair(&mut cli, &mut srv_conn);
    (
        srv_conn
            .negotiated_key_exchange_group()
            .expect("kx group")
            .name(),
        cli.handshake_kind().expect("handshake kind"),
    )
}

#[test]
fn server_default_nine_groups_decoupled_from_client_and_pure_mlkem_tls12_handshakes() {
    let client_default_names: Vec<rustls::NamedGroup> = rustls::crypto::aws_lc_rs::DEFAULT_KX_GROUPS
        .iter()
        .map(|g| g.name())
        .collect();
    assert_eq!(
        client_default_names,
        vec![
            rustls::NamedGroup::X25519MLKEM768,
            rustls::NamedGroup::X25519,
            rustls::NamedGroup::secp256r1,
            rustls::NamedGroup::secp384r1,
        ]
    );

    let (cert_pem, key_pem, roots) = generate_kx_test_identity();
    let default_plan = parse_kx_server_plan(&serde_json::json!({
        "certificates": [{"cert": cert_pem, "key": key_pem}]
    }));
    let default_srv = crate::raw_tls_config::prepared_server(&default_plan).expect("prepared server");
    let server_default_names: Vec<rustls::NamedGroup> = default_srv
        .crypto_provider()
        .kx_groups
        .iter()
        .map(|g| g.name())
        .collect();
    assert_eq!(
        server_default_names,
        vec![
            rustls::NamedGroup::secp384r1MLKEM1024,
            rustls::NamedGroup::X25519MLKEM768,
            rustls::NamedGroup::secp256r1MLKEM768,
            rustls::NamedGroup::MLKEM1024,
            rustls::NamedGroup::MLKEM768,
            rustls::NamedGroup::secp521r1,
            rustls::NamedGroup::secp384r1,
            rustls::NamedGroup::X25519,
            rustls::NamedGroup::secp256r1,
        ]
    );
    assert_eq!(
        default_srv.key_exchange_preference,
        rustls::server::KeyExchangePreference::OfferedKeyShare
    );

    for pure_mlkem in [rustls::NamedGroup::MLKEM1024, rustls::NamedGroup::MLKEM768] {
        assert_eq!(
            run_kx_handshake(Arc::clone(&default_srv), &roots, &[pure_mlkem], false),
            (pure_mlkem, rustls::HandshakeKind::Full)
        );
    }

    let tls12_srv = crate::raw_tls_config::prepared_server(&parse_kx_server_plan(
        &serde_json::json!({
            "minVersion": "1.2",
            "maxVersion": "1.2",
            "certificates": [{"cert": cert_pem, "key": key_pem}]
        }),
    ))
    .expect("tls12 server");
    assert_eq!(
        run_kx_handshake(
            tls12_srv,
            &roots,
            &[
                rustls::NamedGroup::X25519,
                rustls::NamedGroup::secp256r1,
                rustls::NamedGroup::secp521r1,
            ],
            true,
        ),
        (rustls::NamedGroup::secp521r1, rustls::HandshakeKind::Full)
    );
}

#[test]
fn server_key_exchange_preference_matrix_live_handshakes() {
    let (cert_pem, key_pem, roots) = generate_kx_test_identity();
    let default_srv = crate::raw_tls_config::prepared_server(&parse_kx_server_plan(
        &serde_json::json!({
            "certificates": [{"cert": cert_pem, "key": key_pem}]
        }),
    ))
    .expect("default server");
    let tier_srv = crate::raw_tls_config::prepared_server(&parse_kx_server_plan(
        &serde_json::json!({
            "keyExchangePreference": "preferStrongerTier",
            "certificates": [{"cert": cert_pem, "key": key_pem}]
        }),
    ))
    .expect("preferStrongerTier server");
    let order_srv = crate::raw_tls_config::prepared_server(&parse_kx_server_plan(
        &serde_json::json!({
            "keyExchangePreference": "serverOrder",
            "certificates": [{"cert": cert_pem, "key": key_pem}]
        }),
    ))
    .expect("serverOrder server");

    // OfferedKeyShare (default): 0-HRR on offered P-384 even when PQ is supported.
    assert_eq!(
        run_kx_handshake(
            Arc::clone(&default_srv),
            &roots,
            &[rustls::NamedGroup::secp384r1, rustls::NamedGroup::X25519MLKEM768],
            false,
        ),
        (rustls::NamedGroup::secp384r1, rustls::HandshakeKind::Full)
    );
    // PreferStrongerTier: same Tier 3 stays 0-HRR.
    assert_eq!(
        run_kx_handshake(
            Arc::clone(&tier_srv),
            &roots,
            &[
                rustls::NamedGroup::X25519MLKEM768,
                rustls::NamedGroup::secp384r1MLKEM1024,
            ],
            false,
        ),
        (rustls::NamedGroup::X25519MLKEM768, rustls::HandshakeKind::Full)
    );
    // PreferStrongerTier: Tier 2 offered while Tier 3 supported -> HRR upgrade to PQ.
    assert_eq!(
        run_kx_handshake(
            Arc::clone(&tier_srv),
            &roots,
            &[rustls::NamedGroup::secp384r1, rustls::NamedGroup::X25519MLKEM768],
            false,
        ),
        (
            rustls::NamedGroup::X25519MLKEM768,
            rustls::HandshakeKind::FullWithHelloRetryRequest
        )
    );
    // PreferStrongerTier: same Tier 2 (P-384 offered, P-521 also supported) -> 0-HRR P-384.
    assert_eq!(
        run_kx_handshake(
            Arc::clone(&tier_srv),
            &roots,
            &[rustls::NamedGroup::secp384r1, rustls::NamedGroup::secp521r1],
            false,
        ),
        (rustls::NamedGroup::secp384r1, rustls::HandshakeKind::Full)
    );
    // PreferStrongerTier: Tier 1 offered while Tier 2 supported -> HRR upgrade to P-521.
    assert_eq!(
        run_kx_handshake(
            Arc::clone(&tier_srv),
            &roots,
            &[
                rustls::NamedGroup::X25519,
                rustls::NamedGroup::secp384r1,
                rustls::NamedGroup::secp521r1,
            ],
            false,
        ),
        (
            rustls::NamedGroup::secp521r1,
            rustls::HandshakeKind::FullWithHelloRetryRequest
        )
    );
    // ServerOrder: strictly picks C[0] in server order (SecP384r1MLKEM1024 via HRR).
    assert_eq!(
        run_kx_handshake(
            order_srv,
            &roots,
            &[
                rustls::NamedGroup::X25519MLKEM768,
                rustls::NamedGroup::secp384r1MLKEM1024,
            ],
            false,
        ),
        (
            rustls::NamedGroup::secp384r1MLKEM1024,
            rustls::HandshakeKind::FullWithHelloRetryRequest
        )
    );
}
