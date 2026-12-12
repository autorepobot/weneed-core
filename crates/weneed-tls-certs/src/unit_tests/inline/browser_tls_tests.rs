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
    assert!(provider_with_overrides(
        &original,
        Some(BrowserFingerprint::Randomized),
        false,
        Some(&[TlsKeyExchangeGroup::SecP384r1MLKEM1024]),
        None,
    ).is_err());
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

    // Native rustls (None) and Randomized MUST still work on TLS 1.2-only and emit valid TLS 1.2 ClientHello.
    for fp in [None, Some(BrowserFingerprint::Randomized)] {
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
