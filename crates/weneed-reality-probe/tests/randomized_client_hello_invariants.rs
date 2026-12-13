// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Automated property/fuzz verification and real loopback handshakes for
//! `ClientHelloProfile::Randomized` (pure-modern crypto baseline).

use std::collections::HashSet;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::Arc;
use std::thread;

use aws_lc_rs::agreement::{self, PrivateKey, UnparsedPublicKey, X25519};
use rcgen::generate_simple_self_signed;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::client::{ClientHelloProfile, ClientHelloSessionIdProvider, Resumption};
use rustls::pki_types::{CertificateDer, PrivatePkcs8KeyDer, ServerName, UnixTime};
use rustls::{
    ClientConfig, ClientConnection, DigitallySignedStruct, Error, HandshakeKind, NamedGroup,
    RootCertStore, ServerConfig, ServerConnection, SignatureScheme,
};
use weneed_reality_wire::{RealitySessionIdProvider, UnixTimeError, UnixTimeSource};

const ALLOWED_TLS13_SUITES: [u16; 3] = [0x1301, 0x1302, 0x1303];
const ALLOWED_TLS12_SUITES: [u16; 6] = [0xc02b, 0xc02c, 0xcca9, 0xc02f, 0xc030, 0xcca8];
const ALLOWED_MODERN_GROUPS: [u16; 9] = [
    0x11ed, 0x11ec, 0x11eb, 0x0202, 0x0201, 0x0019, 0x0018, 0x001d, 0x0017,
];
const PQ_GROUPS: [u16; 5] = [0x11ec, 0x11eb, 0x11ed, 0x0201, 0x0202];
const PURE_PQ_GROUPS: [u16; 2] = [0x0201, 0x0202];
const STRONG_AUTO_INITIAL_GROUPS: [u16; 5] = [0x11ed, 0x11ec, 0x11eb, 0x0019, 0x0018];
const UNIVERSAL_CLASSICAL_FALLBACK: [u16; 3] = [0x001d, 0x0017, 0x0018];
const ALLOWED_MODERN_SIGS: [u16; 10] = [
    0x0403, 0x0503, 0x0603, 0x0804, 0x0805, 0x0806, 0x0807, 0x0401, 0x0501, 0x0601,
];
const SERVER_PRIVATE: [u8; 32] = [
    0x5d, 0xab, 0x08, 0x7e, 0x62, 0x4a, 0x8a, 0x4b, 0x79, 0xe1, 0x7f, 0x8b, 0x83, 0x80, 0x0e, 0xe6,
    0x6f, 0x3b, 0xb1, 0x29, 0x26, 0x18, 0xb6, 0xfd, 0x1c, 0x2f, 0x8b, 0x27, 0xff, 0x88, 0xe0, 0xeb,
];
const SHORT_ID: [u8; 8] = [0x10, 0x20, 0x30, 0x40, 0x50, 0x60, 0x70, 0x80];

#[derive(Debug)]
struct FixedTime;
impl UnixTimeSource for FixedTime {
    fn unix_seconds(&self) -> Result<u64, UnixTimeError> {
        Ok(1_792_436_400)
    }
}

fn u16_at(bytes: &[u8], at: usize) -> u16 {
    u16::from_be_bytes([bytes[at], bytes[at + 1]])
}

fn is_grease_u16(val: u16) -> bool {
    (val & 0x0f0f) == 0x0a0a && (val >> 8) == (val & 0xff)
}

struct DecodedClientHello {
    session_id: Vec<u8>,
    cipher_suites: Vec<u16>,
    extensions: Vec<(u16, Vec<u8>)>,
    supported_groups: Vec<u16>,
    key_shares: Vec<(u16, Vec<u8>)>,
    signature_schemes: Vec<u16>,
    alpn: Vec<Vec<u8>>,
    cert_compressions: Vec<u16>,
    grease_ech_aead: Option<u16>,
}

#[allow(
    clippy::too_many_lines,
    reason = "test decoder parses all ClientHello fields and extensions sequentially"
)]
fn decode_client_hello(record: &[u8]) -> DecodedClientHello {
    assert!(record.len() > 45, "ClientHello record too short");
    assert_eq!(&record[..3], &[22, 3, 1], "unexpected TLS record header");
    let rec_len = usize::from(u16_at(record, 3));
    assert_eq!(rec_len + 5, record.len(), "record length mismatch");
    let hello = &record[5..];
    assert_eq!(hello[0], 1, "expected ClientHello handshake type");
    let hs_len = ((usize::from(hello[1])) << 16)
        | ((usize::from(hello[2])) << 8)
        | usize::from(hello[3]);
    assert_eq!(hs_len + 4, hello.len(), "handshake length mismatch");

    let sid_len = usize::from(hello[38]);
    let mut at = 39;
    let session_id = hello[at..at + sid_len].to_vec();
    at += sid_len;

    let cs_bytes = usize::from(u16_at(hello, at));
    assert!(cs_bytes > 0 && cs_bytes % 2 == 0, "invalid cipher_suites length");
    at += 2;
    let mut cipher_suites = Vec::with_capacity(cs_bytes / 2);
    for &[hi, lo] in hello[at..at + cs_bytes].as_chunks::<2>().0 {
        cipher_suites.push(u16::from_be_bytes([hi, lo]));
    }
    at += cs_bytes;

    let cm_len = usize::from(hello[at]);
    assert_eq!(&hello[at + 1..at + 1 + cm_len], &[0]);
    at += 1 + cm_len;

    let exts_bytes = usize::from(u16_at(hello, at));
    at += 2;
    let exts_end = at + exts_bytes;
    assert_eq!(exts_end, hello.len(), "trailing bytes after extensions");

    let mut extensions = Vec::new();
    while at < exts_end {
        let typ = u16_at(hello, at);
        let len = usize::from(u16_at(hello, at + 2));
        let payload = hello[at + 4..at + 4 + len].to_vec();
        extensions.push((typ, payload));
        at += 4 + len;
    }
    assert_eq!(at, exts_end);

    let mut supported_groups = Vec::new();
    let mut key_shares = Vec::new();
    let mut signature_schemes = Vec::new();
    let mut alpn = Vec::new();
    let mut cert_compressions = Vec::new();
    let mut grease_ech_aead = None;

    for (typ, payload) in &extensions {
        match *typ {
            10 => {
                let len = usize::from(u16_at(payload, 0));
                assert_eq!(len + 2, payload.len());
                for &[hi, lo] in payload[2..].as_chunks::<2>().0 {
                    supported_groups.push(u16::from_be_bytes([hi, lo]));
                }
            }
            13 => {
                let len = usize::from(u16_at(payload, 0));
                assert_eq!(len + 2, payload.len());
                for &[hi, lo] in payload[2..].as_chunks::<2>().0 {
                    signature_schemes.push(u16::from_be_bytes([hi, lo]));
                }
            }
            16 => {
                let len = usize::from(u16_at(payload, 0));
                assert_eq!(len + 2, payload.len());
                let mut pos = 2;
                while pos < payload.len() {
                    let proto_len = usize::from(payload[pos]);
                    assert!(proto_len > 0);
                    alpn.push(payload[pos + 1..pos + 1 + proto_len].to_vec());
                    pos += 1 + proto_len;
                }
            }
            27 => {
                let len = usize::from(payload[0]);
                assert_eq!(len + 1, payload.len());
                for &[hi, lo] in payload[1..].as_chunks::<2>().0 {
                    cert_compressions.push(u16::from_be_bytes([hi, lo]));
                }
            }
            51 => {
                let len = usize::from(u16_at(payload, 0));
                assert_eq!(len + 2, payload.len());
                let mut pos = 2;
                while pos < payload.len() {
                    let group = u16_at(payload, pos);
                    let klen = usize::from(u16_at(payload, pos + 2));
                    key_shares.push((group, payload[pos + 4..pos + 4 + klen].to_vec()));
                    pos += 4 + klen;
                }
            }
            0xfe0d => {
                assert_eq!(payload[0], 0, "expected Outer ECH");
                grease_ech_aead = Some(u16_at(payload, 3));
            }
            _ => {}
        }
    }

    DecodedClientHello {
        session_id,
        cipher_suites,
        extensions,
        supported_groups,
        key_shares,
        signature_schemes,
        alpn,
        cert_compressions,
        grease_ech_aead,
    }
}

fn assert_no_dups<T: Eq + std::hash::Hash + std::fmt::Debug>(items: &[T], label: &str) {
    let mut seen = HashSet::new();
    for item in items {
        assert!(seen.insert(item), "duplicate {label}: {item:?}");
    }
}

#[allow(
    clippy::struct_excessive_bools,
    reason = "test expectation fixture records orthogonal protocol flags"
)]
struct WireExpectation<'a> {
    expect_tls12: bool,
    expect_tls13: bool,
    disable_pq: bool,
    reality: bool,
    expected_alpn: &'a [&'a [u8]],
    expect_psk_last: bool,
}

#[allow(
    clippy::too_many_lines,
    reason = "test invariant verifier checks all randomized ClientHello wire properties together"
)]
fn assert_c223_invariants(hello: &DecodedClientHello, exp: &WireExpectation<'_>, iter: usize) {
    // 1. No duplicates across all list extensions and cipher suites.
    assert_no_dups(&hello.cipher_suites, "cipher_suites");
    let ext_types: Vec<u16> = hello.extensions.iter().map(|(t, _)| *t).collect();
    assert_no_dups(&ext_types, "extension_types");
    assert_no_dups(&hello.supported_groups, "supported_groups");
    let ks_groups: Vec<u16> = hello.key_shares.iter().map(|(g, _)| *g).collect();
    assert_no_dups(&ks_groups, "key_share_groups");
    assert_no_dups(&hello.signature_schemes, "signature_schemes");
    assert_no_dups(&hello.alpn, "alpn");
    assert_no_dups(&hello.cert_compressions, "cert_compressions");

    if exp.expect_psk_last {
        assert_eq!(
            ext_types.last().copied(),
            Some(41),
            "iter {iter}: PreSharedKey (41) must be strictly last extension"
        );
    } else if let Some(pos) = ext_types.iter().position(|t| *t == 41) {
        assert_eq!(
            pos + 1,
            ext_types.len(),
            "iter {iter}: PreSharedKey must be strictly last extension"
        );
    }

    // 2. ALPN preservation.
    let actual_alpn: Vec<&[u8]> = hello.alpn.iter().map(Vec::as_slice).collect();
    assert_eq!(actual_alpn, exp.expected_alpn, "iter {iter}: ALPN mismatch");

    // 3. Pure-modern cipher suites (zero static RSA, 3DES, CBC-SHA1).
    let non_grease_suites: Vec<u16> = hello
        .cipher_suites
        .iter()
        .copied()
        .filter(|cs| !is_grease_u16(*cs))
        .collect();
    assert_ne!(non_grease_suites, Vec::<u16>::new());
    for &cs in &non_grease_suites {
        let valid_13 = exp.expect_tls13 && ALLOWED_TLS13_SUITES.contains(&cs);
        let valid_12 = exp.expect_tls12 && ALLOWED_TLS12_SUITES.contains(&cs);
        assert!(
            valid_13 || valid_12,
            "iter {iter}: forbidden or version-mismatched suite 0x{cs:04x}"
        );
    }
    if exp.expect_tls13 {
        for &req in &ALLOWED_TLS13_SUITES {
            assert!(
                non_grease_suites.contains(&req),
                "iter {iter}: missing modern TLS 1.3 AEAD suite 0x{req:04x}"
            );
        }
    }
    if exp.expect_tls12 {
        assert!(
            non_grease_suites
                .iter()
                .any(|cs| matches!(cs, 0xc02b | 0xc02c | 0xcca9)),
            "iter {iter}: TLS 1.2 sampling must retain >=1 ECDHE_ECDSA AEAD suite"
        );
        assert!(
            non_grease_suites
                .iter()
                .any(|cs| matches!(cs, 0xc02f | 0xc030 | 0xcca8)),
            "iter {iter}: TLS 1.2 sampling must retain >=1 ECDHE_RSA AEAD suite"
        );
    }

    // 4. GREASE ECH HPKE AEAD self-consistency (CVE-2026-27017 immunity).
    if let Some(aead_id) = hello.grease_ech_aead {
        assert!(exp.expect_tls13, "GREASE ECH requires TLS 1.3");
        let first_13 = non_grease_suites
            .iter()
            .copied()
            .find(|cs| ALLOWED_TLS13_SUITES.contains(cs))
            .expect("TLS 1.3 suite missing");
        let expected_aead = if first_13 == 0x1303 { 0x0003 } else { 0x0001 };
        assert_eq!(
            aead_id, expected_aead,
            "iter {iter}: GREASE ECH aead 0x{aead_id:04x} != expected 0x{expected_aead:04x} for first TLS1.3 suite 0x{first_13:04x}"
        );
    }

    // 5. Pure-modern signature schemes (zero SHA-1 / DSA / ML-DSA / Ed448).
    assert_ne!(hello.signature_schemes, Vec::<u16>::new());
    for &sig in &hello.signature_schemes {
        assert!(
            ALLOWED_MODERN_SIGS.contains(&sig),
            "iter {iter}: non-modern signature scheme 0x{sig:04x}"
        );
    }

    // 6. Pure-modern SupportedGroups + single-source KeyShare invariants (RFC 8446 §4.2.8).
    assert_ne!(hello.supported_groups, Vec::<u16>::new());
    let sg_greases: Vec<u16> = hello
        .supported_groups
        .iter()
        .copied()
        .filter(|g| is_grease_u16(*g))
        .collect();
    assert!(sg_greases.len() <= 1, "at most 1 GREASE group");
    for &g in &hello.supported_groups {
        if !is_grease_u16(g) {
            assert!(
                ALLOWED_MODERN_GROUPS.contains(&g),
                "iter {iter}: forbidden named group 0x{g:04x}"
            );
            if exp.disable_pq || !exp.expect_tls13 {
                assert!(
                    !PQ_GROUPS.contains(&g),
                    "iter {iter}: PQ group 0x{g:04x} offered with PQ disabled/TLS1.2-only"
                );
            }
        }
    }

    if exp.expect_tls13 {
        // Strict subset + matching GREASE + identical relative order.
        let mut last_idx: Option<usize> = None;
        let mut real_count = 0usize;
        for (group, pub_key) in &hello.key_shares {
            let idx = hello
                .supported_groups
                .iter()
                .position(|sg| sg == group)
                .unwrap_or_else(|| {
                    panic!("iter {iter}: KeyShare 0x{group:04x} missing from SupportedGroups")
                });
            if let Some(prev) = last_idx {
                assert!(
                    idx > prev,
                    "iter {iter}: KeyShare order diverged from SupportedGroups"
                );
            }
            last_idx = Some(idx);

            if is_grease_u16(*group) {
                assert_eq!(pub_key, &[0], "GREASE KeyShare payload");
                assert_eq!(
                    sg_greases.first().copied(),
                    Some(*group),
                    "GREASE KeyShare must use exact SupportedGroups GREASE codepoint"
                );
            } else {
                real_count += 1;
                let expected_len = match *group {
                    0x11ed => 97 + 1568,
                    0x11ec => 1184 + 32,
                    0x11eb => 65 + 1184,
                    0x0202 => 1568,
                    0x0201 => 1184,
                    0x001d => 32,
                    0x0017 => 65,
                    0x0018 => 97,
                    0x0019 => 133,
                    other => panic!("unexpected real KeyShare group 0x{other:04x}"),
                };
                assert_eq!(
                    pub_key.len(),
                    expected_len,
                    "iter {iter}: unexpected KeyShare key len for 0x{group:04x}"
                );
            }
        }
        assert!(
            real_count >= 1,
            "iter {iter}: must emit >=1 real non-GREASE KeyShare"
        );
    }

    // 7. REALITY invariant: usable X25519 in BOTH SupportedGroups & KeyShare without HRR.
    if exp.reality {
        let sg_has_usable_x25519 = hello.supported_groups.contains(&0x001d)
            || (!exp.disable_pq && hello.supported_groups.contains(&0x11ec));
        assert!(
            sg_has_usable_x25519,
            "iter {iter}: REALITY SupportedGroups missing X25519 / X25519MLKEM768"
        );
        let ks_has_usable_x25519 = ks_groups.contains(&0x001d)
            || (!exp.disable_pq && ks_groups.contains(&0x11ec));
        assert!(
            ks_has_usable_x25519,
            "iter {iter}: REALITY KeyShare missing X25519 / X25519MLKEM768"
        );
        if let (Some(hyb), Some(x25519)) = (
            hello.key_shares.iter().find(|(g, _)| *g == 0x11ec),
            hello.key_shares.iter().find(|(g, _)| *g == 0x001d),
        ) {
            assert_eq!(
                &hyb.1[1184..],
                x25519.1.as_slice(),
                "iter {iter}: REALITY X25519MLKEM768 + X25519 must reuse identical X25519 key"
            );
        }
        assert_eq!(hello.session_id.len(), 32);
        assert!(hello.session_id.iter().any(|&b| b != 0));
    }
}

fn emit_wire_hello(config: &Arc<ClientConfig>, sni: &str) -> DecodedClientHello {
    let mut conn = ClientConnection::new(
        Arc::clone(config),
        ServerName::try_from(sni.to_owned()).unwrap(),
    )
    .unwrap();
    let mut wire = Vec::new();
    conn.write_tls(&mut wire).unwrap();
    decode_client_hello(&wire)
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "statistical invariant test exercises randomized ClientHello pool across all profiles"
)]
fn randomized_tls_client_hellos_preserve_wire_and_modern_profile_invariants() {
    let mut seen_ech_aes = 0usize;
    let mut seen_ech_chacha = 0usize;
    let mut distinct_ext_orders = HashSet::new();
    let mut distinct_group_orders = HashSet::new();
    let mut distinct_cipher_orders = HashSet::new();
    let mut seen_reused_hybrid = 0usize;
    let mut seen_independent_hybrid = 0usize;

    // 1. 1,600 randomized TLS connections across full pool & mixed ALPNs (incl. default_provider).
    let alpn_cases: [&[&[u8]]; 4] = [
        &[],
        &[b"http/1.1"],
        &[b"h2"],
        &[b"h2", b"http/1.1"],
    ];
    for (idx, alpn) in alpn_cases.iter().enumerate() {
        let prov = if idx % 2 == 0 {
            Arc::new(rustls::crypto::aws_lc_rs::randomized_provider())
        } else {
            Arc::new(rustls::crypto::aws_lc_rs::default_provider())
        };
        let mut cfg = ClientConfig::builder_with_provider(prov)
            .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])
            .unwrap()
            .with_root_certificates(RootCertStore::empty())
            .with_no_client_auth()
            .with_client_hello_profile(ClientHelloProfile::Randomized);
        cfg.alpn_protocols = alpn.iter().map(|p| p.to_vec()).collect();
        let cfg = Arc::new(cfg);

        for iter in 0..400 {
            let hello = emit_wire_hello(&cfg, "randomized.example");
            assert_c223_invariants(
                &hello,
                &WireExpectation {
                    expect_tls12: true,
                    expect_tls13: true,
                    disable_pq: false,
                    reality: false,
                    expected_alpn: alpn,
                    expect_psk_last: false,
                },
                idx * 400 + iter,
            );
            match hello.grease_ech_aead {
                Some(0x0001) => seen_ech_aes += 1,
                Some(0x0003) => seen_ech_chacha += 1,
                Some(other) => panic!("unexpected ECH aead 0x{other:04x}"),
                None => {}
            }
            if let (Some(h), Some(x)) = (
                hello.key_shares.iter().find(|(g, _)| *g == 0x11ec),
                hello.key_shares.iter().find(|(g, _)| *g == 0x001d),
            ) {
                if &h.1[1184..] == x.1.as_slice() {
                    seen_reused_hybrid += 1;
                } else {
                    seen_independent_hybrid += 1;
                }
            }
            distinct_ext_orders.insert(
                hello
                    .extensions
                    .iter()
                    .map(|(t, _)| *t)
                    .filter(|t| !is_grease_u16(*t))
                    .collect::<Vec<_>>(),
            );
            distinct_group_orders.insert(
                hello
                    .supported_groups
                    .iter()
                    .copied()
                    .filter(|g| !is_grease_u16(*g))
                    .collect::<Vec<_>>(),
            );
            distinct_cipher_orders.insert(
                hello
                    .cipher_suites
                    .iter()
                    .copied()
                    .filter(|c| !is_grease_u16(*c))
                    .collect::<Vec<_>>(),
            );
        }
    }
    assert!(seen_ech_aes > 0 && seen_ech_chacha > 0, "expected both ECH AEADs ({seen_ech_aes}/{seen_ech_chacha})");
    assert!(distinct_ext_orders.len() >= 64, "ext diversity too low: {}", distinct_ext_orders.len());
    assert!(distinct_group_orders.len() >= 12, "group diversity too low: {}", distinct_group_orders.len());
    assert!(distinct_cipher_orders.len() >= 20, "cipher diversity too low: {}", distinct_cipher_orders.len());
    assert!(seen_reused_hybrid > 0 && seen_independent_hybrid > 0, "expected both hybrid reuse and independent shares");

    // 2. 250 with disablePqKeyExchange = true.
    let mut cfg_no_pq = ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::randomized_provider(),
    ))
    .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])
    .unwrap()
    .with_root_certificates(RootCertStore::empty())
    .with_no_client_auth()
    .with_client_hello_profile(ClientHelloProfile::Randomized);
    cfg_no_pq.disable_pq_key_exchange = true;
    cfg_no_pq.alpn_protocols = vec![b"h2".to_vec()];
    let cfg_no_pq = Arc::new(cfg_no_pq);
    for iter in 0..250 {
        let hello = emit_wire_hello(&cfg_no_pq, "nopq.example");
        assert_c223_invariants(
            &hello,
            &WireExpectation {
                expect_tls12: true,
                expect_tls13: true,
                disable_pq: true,
                reality: false,
                expected_alpn: &[b"h2"],
                expect_psk_last: false,
            },
            iter,
        );
    }

    // 3. 250 with explicit modern keyExchangeGroups = [P256, X25519].
    let mut cfg_explicit_groups = ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::randomized_provider(),
    ))
    .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])
    .unwrap()
    .with_root_certificates(RootCertStore::empty())
    .with_no_client_auth()
    .with_client_hello_profile(ClientHelloProfile::Randomized);
    cfg_explicit_groups.explicit_key_exchange_groups =
        Some(vec![NamedGroup::secp256r1, NamedGroup::X25519]);
    let cfg_explicit_groups = Arc::new(cfg_explicit_groups);
    for iter in 0..250 {
        let hello = emit_wire_hello(&cfg_explicit_groups, "explicit.example");
        assert_c223_invariants(
            &hello,
            &WireExpectation {
                expect_tls12: true,
                expect_tls13: true,
                disable_pq: true,
                reality: false,
                expected_alpn: &[],
                expect_psk_last: false,
            },
            iter,
        );
        let real_sg: Vec<u16> = hello
            .supported_groups
            .into_iter()
            .filter(|g| !is_grease_u16(*g))
            .collect();
        assert_eq!(real_sg, vec![0x0017, 0x001d]);
    }

    // 4. 250 with TLS 1.2 + TLS 1.3 explicit modern ECDHE-AEAD cipherSuites + another 250 TLS 1.2-only.
    let mut cfg_explicit_suites = ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::randomized_provider(),
    ))
    .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])
    .unwrap()
    .with_root_certificates(RootCertStore::empty())
    .with_no_client_auth()
    .with_client_hello_profile(ClientHelloProfile::Randomized);
    cfg_explicit_suites.explicit_tls12_cipher_suites = Some(vec![
        rustls::CipherSuite::TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
        rustls::CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
    ]);
    let cfg_explicit_suites = Arc::new(cfg_explicit_suites);
    for iter in 0..250 {
        let hello = emit_wire_hello(&cfg_explicit_suites, "suites.example");
        assert_c223_invariants(
            &hello,
            &WireExpectation {
                expect_tls12: true,
                expect_tls13: true,
                disable_pq: false,
                reality: false,
                expected_alpn: &[],
                expect_psk_last: false,
            },
            iter,
        );
        let tls12_part: Vec<u16> = hello
            .cipher_suites
            .iter()
            .copied()
            .filter(|c| !is_grease_u16(*c) && !ALLOWED_TLS13_SUITES.contains(c))
            .collect();
        assert_eq!(tls12_part, vec![0xcca8, 0xc02b]);
    }

    let cfg_tls12_only = Arc::new(
        ClientConfig::builder_with_provider(Arc::new(
            rustls::crypto::aws_lc_rs::randomized_provider(),
        ))
        .with_protocol_versions(&[&rustls::version::TLS12])
        .unwrap()
        .with_root_certificates(RootCertStore::empty())
        .with_no_client_auth()
        .with_client_hello_profile(ClientHelloProfile::Randomized),
    );
    for iter in 0..250 {
        let hello = emit_wire_hello(&cfg_tls12_only, "tls12.example");
        assert_c223_invariants(
            &hello,
            &WireExpectation {
                expect_tls12: true,
                expect_tls13: false,
                disable_pq: true,
                reality: false,
                expected_alpn: &[],
                expect_psk_last: false,
            },
            iter,
        );
    }
}

#[test]
fn randomized_reality_client_hellos_preserve_x25519_and_wire_invariants() {
    let server = PrivateKey::from_private_key(&X25519, &SERVER_PRIVATE).unwrap();
    let server_pub: [u8; 32] = server.compute_public_key().unwrap().as_ref().try_into().unwrap();
    let sid_provider: Arc<dyn ClientHelloSessionIdProvider> = Arc::new(
        RealitySessionIdProvider::with_time_source([26, 6, 27], server_pub, &SHORT_ID, Arc::new(FixedTime))
            .unwrap(),
    );

    for (disable_pq, count) in [(false, 1500usize), (true, 1000usize)] {
        let mut cfg = ClientConfig::builder_with_provider(Arc::new(
            rustls::crypto::aws_lc_rs::randomized_provider(),
        ))
        .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])
        .unwrap()
        .with_root_certificates(RootCertStore::empty())
        .with_no_client_auth()
        .with_client_hello_profile(ClientHelloProfile::Randomized);
        cfg.disable_pq_key_exchange = disable_pq;
        cfg.alpn_protocols = vec![b"h2".to_vec()];
        let cfg = Arc::new(cfg.with_client_hello_session_id_provider(Arc::clone(&sid_provider)));

        for iter in 0..count {
            let hello = emit_wire_hello(&cfg, "www.microsoft.com");
            assert_c223_invariants(
                &hello,
                &WireExpectation {
                    expect_tls12: true,
                    expect_tls13: true,
                    disable_pq,
                    reality: true,
                    expected_alpn: &[b"h2"],
                    expect_psk_last: false,
                },
                iter,
            );
            // Prove the emitted ClientHello contains a usable X25519 public share
            // matching server-side ECDH key agreement without HRR.
            let x25519_pub = hello
                .key_shares
                .iter()
                .find(|(g, _)| *g == 0x001d)
                .map_or_else(
                    || {
                        &hello
                            .key_shares
                            .iter()
                            .find(|(g, _)| *g == 0x11ec)
                            .expect("X25519 or X25519MLKEM768 share required")
                            .1[1184..]
                    },
                    |(_, k)| k.as_slice(),
                );
            let mut secret = [0u8; 32];
            agreement::agree(&server, UnparsedPublicKey::new(&X25519, x25519_pub), (), |s| {
                secret.copy_from_slice(s);
                Ok(())
            })
            .unwrap();
            assert!(secret.iter().any(|&b| b != 0));
        }
    }
}

#[derive(Debug)]
struct CustomSigVerifier(Vec<SignatureScheme>);
impl ServerCertVerifier for CustomSigVerifier {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, Error> {
        Ok(ServerCertVerified::assertion())
    }
    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        Ok(HandshakeSignatureValid::assertion())
    }
    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        Ok(HandshakeSignatureValid::assertion())
    }
    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.0.clone()
    }
}

#[test]
fn randomized_strips_sha1_signature_schemes_and_rejects_sha1_only_verifier() {
    let mixed = Arc::new(CustomSigVerifier(vec![
        SignatureScheme::RSA_PKCS1_SHA1,
        SignatureScheme::ECDSA_SHA1_Legacy,
        SignatureScheme::ECDSA_NISTP256_SHA256,
        SignatureScheme::RSA_PSS_SHA256,
        SignatureScheme::ED25519,
        SignatureScheme::ED448,
    ]));
    let cfg_mixed = Arc::new(
        ClientConfig::builder_with_provider(Arc::new(
            rustls::crypto::aws_lc_rs::randomized_provider(),
        ))
        .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])
        .unwrap()
        .dangerous()
        .with_custom_certificate_verifier(mixed)
        .with_no_client_auth()
        .with_client_hello_profile(ClientHelloProfile::Randomized),
    );
    for _ in 0..200 {
        let hello = emit_wire_hello(&cfg_mixed, "nosha1.example");
        for &sig in &hello.signature_schemes {
            assert!(ALLOWED_MODERN_SIGS.contains(&sig), "disallowed sig 0x{sig:04x}");
            assert_ne!(sig, 0x0201);
            assert_ne!(sig, 0x0203);
            assert_ne!(sig, 0x0808);
        }
    }

    let sha1_only = Arc::new(CustomSigVerifier(vec![
        SignatureScheme::RSA_PKCS1_SHA1,
        SignatureScheme::ECDSA_SHA1_Legacy,
    ]));
    let cfg_sha1_only = Arc::new(
        ClientConfig::builder_with_provider(Arc::new(
            rustls::crypto::aws_lc_rs::randomized_provider(),
        ))
        .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])
        .unwrap()
        .dangerous()
        .with_custom_certificate_verifier(sha1_only)
        .with_no_client_auth()
        .with_client_hello_profile(ClientHelloProfile::Randomized),
    );
    assert!(
        ClientConnection::new(
            cfg_sha1_only,
            ServerName::try_from("sha1only.example").unwrap()
        )
        .is_err()
    );
}

#[test]
fn randomized_rejects_obsolete_groups_and_cbc_overrides() {
    // Non-modern / unsupported groups (e.g. FFDHE2048, MLKEM512) must still be rejected.
    for rejected_group in [NamedGroup::FFDHE2048, NamedGroup::MLKEM512] {
        let mut cfg = ClientConfig::builder_with_provider(Arc::new(
            rustls::crypto::aws_lc_rs::randomized_provider(),
        ))
        .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])
        .expect("versions")
        .with_root_certificates(RootCertStore::empty())
        .with_no_client_auth()
        .with_client_hello_profile(ClientHelloProfile::Randomized);
        cfg.explicit_key_exchange_groups = Some(vec![rejected_group]);
        assert!(
            ClientConnection::new(
                Arc::new(cfg),
                ServerName::try_from("bad.example").expect("sni")
            )
            .is_err(),
            "obsolete/unsupported group {rejected_group:?} must be rejected"
        );
    }

    // All 9 modern negotiable groups (including SecP384r1MLKEM1024 and pure ML-KEM) are accepted.
    for allowed_group in [
        NamedGroup::secp384r1MLKEM1024,
        NamedGroup::MLKEM1024,
        NamedGroup::MLKEM768,
    ] {
        let mut cfg = ClientConfig::builder_with_provider(Arc::new(
            rustls::crypto::aws_lc_rs::randomized_provider(),
        ))
        .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])
        .expect("versions")
        .with_root_certificates(RootCertStore::empty())
        .with_no_client_auth()
        .with_client_hello_profile(ClientHelloProfile::Randomized);
        cfg.explicit_key_exchange_groups = Some(vec![allowed_group]);
        assert!(
            ClientConnection::new(
                Arc::new(cfg),
                ServerName::try_from("modern.example").expect("sni")
            )
            .is_ok(),
            "modern 9-pool group {allowed_group:?} must be accepted"
        );
    }

    let mut cfg_cbc = ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::tls12_legacy_compatibility_provider().unwrap(),
    ))
    .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])
    .unwrap()
    .with_root_certificates(RootCertStore::empty())
    .with_no_client_auth()
    .with_client_hello_profile(ClientHelloProfile::Randomized);
    cfg_cbc.explicit_tls12_cipher_suites =
        Some(vec![rustls::CipherSuite::TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA]);
    assert!(
        ClientConnection::new(
            Arc::new(cfg_cbc),
            ServerName::try_from("badcbc.example").unwrap()
        )
        .is_err()
    );
}

fn run_tcp_echo_handshake(
    context: &str,
    client_cfg: Arc<ClientConfig>,
    server_cfg: Arc<ServerConfig>,
) -> HandshakeKind {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let srv_ctx = context.to_string();

    let server_handle = thread::spawn(move || {
        let (mut tcp, _) = listener.accept().unwrap();
        let mut srv = ServerConnection::new(server_cfg).unwrap();
        let mut tls = rustls::Stream::new(&mut srv, &mut tcp);
        let mut buf = [0u8; 64];
        let n = tls
            .read(&mut buf)
            .unwrap_or_else(|e| panic!("[{srv_ctx}] server read failed: {e:?}"));
        assert_eq!(&buf[..n], b"ping-randomized-c223");
        tls.write_all(b"pong-randomized-c223")
            .unwrap_or_else(|e| panic!("[{srv_ctx}] server write failed: {e:?}"));
        tls.flush().unwrap();
    });

    let mut tcp = TcpStream::connect(addr).unwrap();
    let mut cli = ClientConnection::new(
        client_cfg,
        ServerName::try_from("loopback.example").unwrap(),
    )
    .unwrap();
    {
        let mut tls = rustls::Stream::new(&mut cli, &mut tcp);
        tls.write_all(b"ping-randomized-c223")
            .unwrap_or_else(|e| panic!("[{context}] client write failed: {e:?}"));
        tls.flush()
            .unwrap_or_else(|e| panic!("[{context}] client flush failed: {e:?}"));
        let mut reply = [0u8; 64];
        let mut total = 0;
        while total < b"pong-randomized-c223".len() {
            let n = tls
                .read(&mut reply[total..])
                .unwrap_or_else(|e| panic!("[{context}] client read failed: {e:?}"));
            assert!(n > 0);
            total += n;
        }
        assert_eq!(&reply[..total], b"pong-randomized-c223");
    }
    server_handle.join().unwrap();
    cli.handshake_kind().unwrap()
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "end-to-end TCP loopback test covers TLS 1.3, TLS 1.2, HRR, compression, and resumption"
)]
fn randomized_real_tcp_loopback_handshakes_tls13_tls12_hrr_compression_and_resumption() {
    let identity = generate_simple_self_signed(vec!["loopback.example".into()]).unwrap();
    let mut roots = RootCertStore::empty();
    roots.add(identity.cert.der().clone()).unwrap();
    let cert_chain = vec![identity.cert.der().clone()];
    let key_der = || PrivatePkcs8KeyDer::from(identity.signing_key.serialize_der()).into();

    // 1. TLS 1.3 + compressed cert + resumption (PreSharedKey strictly last on 2nd connection).
    let mut srv_13 = ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_protocol_versions(&[&rustls::version::TLS13])
    .unwrap()
    .with_no_client_auth()
    .with_single_cert(cert_chain.clone(), key_der())
    .unwrap();
    srv_13.cert_compressors = vec![rustls::compress::BROTLI_COMPRESSOR, rustls::compress::ZLIB_COMPRESSOR];
    srv_13.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    let srv_13 = Arc::new(srv_13);

    let mut cli_13 = ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::randomized_provider(),
    ))
    .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])
    .unwrap()
    .with_root_certificates(roots.clone())
    .with_no_client_auth()
    .with_client_hello_profile(ClientHelloProfile::Randomized);
    cli_13.alpn_protocols = vec![b"h2".to_vec()];
    cli_13.resumption = Resumption::in_memory_sessions(16);
    let cli_13 = Arc::new(cli_13);

    for attempt in 0..16 {
        let kind = run_tcp_echo_handshake(
            &format!("tls13 attempt {attempt}"),
            Arc::clone(&cli_13),
            Arc::clone(&srv_13),
        );
        if attempt == 0 {
            assert!(
                matches!(
                    kind,
                    HandshakeKind::Full | HandshakeKind::FullWithHelloRetryRequest
                ),
                "unexpected initial handshake kind: {kind:?}"
            );
        } else {
            assert_eq!(kind, HandshakeKind::Resumed, "attempt {attempt} should resume");
        }
    }
    // Confirm the stored PSK ClientHello has PreSharedKey strictly last and still satisfies randomized invariants.
    let resumed_wire = emit_wire_hello(&cli_13, "loopback.example");
    assert_c223_invariants(
        &resumed_wire,
        &WireExpectation {
            expect_tls12: true,
            expect_tls13: true,
            disable_pq: false,
            reality: false,
            expected_alpn: &[b"h2"],
            expect_psk_last: true,
        },
        0,
    );

    // 2. TLS 1.2 loopback (modern ECDHE AEAD only).
    let srv_12 = Arc::new(
        ServerConfig::builder_with_provider(Arc::new(
            rustls::crypto::aws_lc_rs::default_provider(),
        ))
        .with_protocol_versions(&[&rustls::version::TLS12])
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(cert_chain.clone(), key_der())
        .unwrap(),
    );
    let cli_12 = Arc::new(
        ClientConfig::builder_with_provider(Arc::new(
            rustls::crypto::aws_lc_rs::randomized_provider(),
        ))
        .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])
        .unwrap()
        .with_root_certificates(roots.clone())
        .with_no_client_auth()
        .with_client_hello_profile(ClientHelloProfile::Randomized),
    );
    for attempt in 0..12 {
        assert_eq!(
            run_tcp_echo_handshake(
                &format!("tls12 attempt {attempt}"),
                Arc::clone(&cli_12),
                Arc::clone(&srv_12),
            ),
            HandshakeKind::Full
        );
    }

    // 3. Deterministic HelloRetryRequest (HRR) loopback: client offers
    //    [X25519, secp256r1, secp384r1] (Randomized picks 1-2 prefix KeyShares,
    //    never reaching secp384r1 at index 2); server accepts only secp384r1 -> forces HRR.
    let mut hrr_srv_prov = rustls::crypto::aws_lc_rs::default_provider();
    hrr_srv_prov
        .kx_groups
        .retain(|g| g.name() == NamedGroup::secp384r1);
    let srv_hrr = Arc::new(
        ServerConfig::builder_with_provider(Arc::new(hrr_srv_prov))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(cert_chain.clone(), key_der())
            .unwrap(),
    );
    let mut cli_hrr = ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::randomized_provider(),
    ))
    .with_protocol_versions(&[&rustls::version::TLS13])
    .unwrap()
    .with_root_certificates(roots.clone())
    .with_no_client_auth()
    .with_client_hello_profile(ClientHelloProfile::Randomized);
    cli_hrr.explicit_key_exchange_groups = Some(vec![
        NamedGroup::X25519,
        NamedGroup::secp256r1,
        NamedGroup::secp384r1,
    ]);
    let cli_hrr = Arc::new(cli_hrr);
    for attempt in 0..10 {
        assert_eq!(
            run_tcp_echo_handshake(
                &format!("hrr attempt {attempt}"),
                Arc::clone(&cli_hrr),
                Arc::clone(&srv_hrr),
            ),
            HandshakeKind::FullWithHelloRetryRequest
        );
    }

    // 4. Hybrid PQ KeyShare -> classical component HRR loopback:
    //    Client offers [X25519MLKEM768, secp256r1, X25519] (CH1 sends X25519MLKEM768
    //    without a separate X25519 KeyShareEntry); server accepts only X25519 -> forces HRR(X25519).
    let mut hrr_hybrid_srv_prov = rustls::crypto::aws_lc_rs::default_provider();
    hrr_hybrid_srv_prov
        .kx_groups
        .retain(|g| g.name() == NamedGroup::X25519);
    let srv_hrr_hybrid = Arc::new(
        ServerConfig::builder_with_provider(Arc::new(hrr_hybrid_srv_prov))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(cert_chain, key_der())
            .unwrap(),
    );
    let mut cli_hrr_hybrid = ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::randomized_provider(),
    ))
    .with_protocol_versions(&[&rustls::version::TLS13])
    .unwrap()
    .with_root_certificates(roots)
    .with_no_client_auth()
    .with_client_hello_profile(ClientHelloProfile::Randomized);
    cli_hrr_hybrid.explicit_key_exchange_groups = Some(vec![
        NamedGroup::X25519MLKEM768,
        NamedGroup::secp256r1,
        NamedGroup::X25519,
    ]);
    let cli_hrr_hybrid = Arc::new(cli_hrr_hybrid);
    let mut saw_full = false;
    let mut saw_hrr = false;
    for attempt in 0..40 {
        let kind = run_tcp_echo_handshake(
            &format!("hrr-hybrid-to-x25519 attempt {attempt}"),
            Arc::clone(&cli_hrr_hybrid),
            Arc::clone(&srv_hrr_hybrid),
        );
        match kind {
            HandshakeKind::Full => saw_full = true,
            HandshakeKind::FullWithHelloRetryRequest => saw_hrr = true,
            HandshakeKind::Resumed => {
                panic!("unexpected resumed handshake on hybrid->x25519 attempt {attempt}")
            }
        }
    }
    assert!(
        saw_full && saw_hrr,
        "expected both 1-RTT hybrid reuse and HRR(X25519) across 40 trials (saw_full={saw_full}, saw_hrr={saw_hrr})"
    );
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "verifies hardened randomized and randomizedStrongShare wire invariants and HRR/REALITY handshakes"
)]
fn randomized_hardened_and_strong_share_invariants_and_hrr_loopback() {
    // 1. Auto-sampled `Randomized` (randomizedHardened):
    //    - full 9-group pool (pure ML-KEM never first/alone/initial share)
    //    - ordinary TLS key_share[0] strictly > P-256; non-P384 attaches universal >= P-256 fallback
    let tls_rand_cfg = Arc::new(
        ClientConfig::builder_with_provider(Arc::new(
            rustls::crypto::aws_lc_rs::randomized_provider(),
        ))
        .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])
        .expect("versions")
        .with_root_certificates(RootCertStore::empty())
        .with_no_client_auth()
        .with_client_hello_profile(ClientHelloProfile::Randomized),
    );
    let mut saw_pure_mlkem = false;
    let mut saw_p384_mlkem1024_share = false;
    for iter in 0..400 {
        let hello = emit_wire_hello(&tls_rand_cfg, "hardened.example");
        assert_c223_invariants(
            &hello,
            &WireExpectation {
                expect_tls12: true,
                expect_tls13: true,
                disable_pq: false,
                reality: false,
                expected_alpn: &[],
                expect_psk_last: false,
            },
            iter,
        );
        let real_sg: Vec<u16> = hello
            .supported_groups
            .iter()
            .copied()
            .filter(|g| !is_grease_u16(*g))
            .collect();
        let real_ks: Vec<u16> = hello
            .key_shares
            .iter()
            .map(|(g, _)| *g)
            .filter(|g| !is_grease_u16(*g))
            .collect();
        assert!(real_sg.len() >= 2);
        assert!(
            !PURE_PQ_GROUPS.contains(&real_sg[0]),
            "iter {iter}: pure ML-KEM must never be first in supported_groups"
        );
        if real_sg.iter().any(|g| PURE_PQ_GROUPS.contains(g)) {
            saw_pure_mlkem = true;
        }
        assert!(
            STRONG_AUTO_INITIAL_GROUPS.contains(&real_ks[0]),
            "iter {iter}: key_share[0] 0x{:04x} must be strictly > P-256",
            real_ks[0]
        );
        assert!(
            !real_ks.iter().any(|g| PURE_PQ_GROUPS.contains(g)),
            "iter {iter}: pure ML-KEM must never be offered as initial key_share"
        );
        if real_ks[0] == 0x11ed {
            saw_p384_mlkem1024_share = true;
        }
        if real_ks[0] != 0x0018 {
            assert_eq!(real_ks.len(), 2, "iter {iter}: non-P384 primary needs universal fallback");
            assert!(
                UNIVERSAL_CLASSICAL_FALLBACK.contains(&real_ks[1]),
                "iter {iter}: fallback 0x{:04x} must be X25519/P256/P384",
                real_ks[1]
            );
        }
    }
    assert!(saw_pure_mlkem, "expected pure ML-KEM in 9-group supported_groups sample");
    assert!(saw_p384_mlkem1024_share, "expected SecP384r1MLKEM1024 initial key_share");

    // 2. Auto-sampled `RandomizedStrongShare`:
    //    - ordinary TLS: full 9-group supported_groups; ALL key_shares >= P-384 (never X25519 or P256)
    //    - ordinary TLS + disablePqKeyExchange=true: legal, initial shares strictly in {P521, P384}
    for disable_pq in [false, true] {
        let mut strong_cfg = ClientConfig::builder_with_provider(Arc::new(
            rustls::crypto::aws_lc_rs::randomized_provider(),
        ))
        .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])
        .expect("versions")
        .with_root_certificates(RootCertStore::empty())
        .with_no_client_auth()
        .with_client_hello_profile(ClientHelloProfile::RandomizedStrongShare);
        strong_cfg.disable_pq_key_exchange = disable_pq;
        let strong_cfg = Arc::new(strong_cfg);

        for iter in 0..300 {
            let hello = emit_wire_hello(&strong_cfg, "strong.example");
            assert_c223_invariants(
                &hello,
                &WireExpectation {
                    expect_tls12: true,
                    expect_tls13: true,
                    disable_pq,
                    reality: false,
                    expected_alpn: &[],
                    expect_psk_last: false,
                },
                iter,
            );
            let real_ks: Vec<u16> = hello
                .key_shares
                .iter()
                .map(|(g, _)| *g)
                .filter(|g| !is_grease_u16(*g))
                .collect();
            assert_ne!(
                real_ks.len(),
                0,
                "randomizedStrongShare must emit at least one non-GREASE key_share"
            );
            for &g in &real_ks {
                assert!(
                    g != 0x001d && g != 0x0017 && !PURE_PQ_GROUPS.contains(&g),
                    "disable_pq={disable_pq} iter={iter}: forbidden key_share 0x{g:04x} under randomizedStrongShare"
                );
                if disable_pq {
                    assert!(
                        matches!(g, 0x0018 | 0x0019),
                        "disable_pq=true must only emit P384/P521 shares, got 0x{g:04x}"
                    );
                }
            }
            if real_ks.len() == 2 {
                assert_ne!(real_ks[0], 0x0018);
                assert_eq!(real_ks[1], 0x0018);
            } else {
                assert_eq!(real_ks.len(), 1);
            }
        }
    }

    // 3. REALITY under `Randomized` vs `RandomizedStrongShare`:
    let server = PrivateKey::from_private_key(&X25519, &SERVER_PRIVATE).expect("server key");
    let server_pub: [u8; 32] = server
        .compute_public_key()
        .expect("pub")
        .as_ref()
        .try_into()
        .expect("32B");
    let sid_provider: Arc<dyn ClientHelloSessionIdProvider> = Arc::new(
        RealitySessionIdProvider::with_time_source(
            [26, 6, 27],
            server_pub,
            &SHORT_ID,
            Arc::new(FixedTime),
        )
        .expect("sid provider"),
    );

    // 3a. REALITY `Randomized` default -> ALWAYS [X25519MLKEM768, X25519]; disable_pq -> ALWAYS [X25519].
    for disable_pq in [false, true] {
        let mut cfg = ClientConfig::builder_with_provider(Arc::new(
            rustls::crypto::aws_lc_rs::randomized_provider(),
        ))
        .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])
        .expect("versions")
        .with_root_certificates(RootCertStore::empty())
        .with_no_client_auth()
        .with_client_hello_profile(ClientHelloProfile::Randomized);
        cfg.disable_pq_key_exchange = disable_pq;
        let cfg = Arc::new(cfg.with_client_hello_session_id_provider(Arc::clone(&sid_provider)));
        for iter in 0..200 {
            let hello = emit_wire_hello(&cfg, "www.microsoft.com");
            let real_ks: Vec<u16> = hello
                .key_shares
                .iter()
                .map(|(g, _)| *g)
                .filter(|g| !is_grease_u16(*g))
                .collect();
            let expected = if disable_pq {
                vec![0x001d]
            } else {
                vec![0x11ec, 0x001d]
            };
            assert_eq!(
                real_ks, expected,
                "REALITY randomized key_share mismatch at disable_pq={disable_pq} iter={iter}"
            );
        }
    }

    // 3b. REALITY `RandomizedStrongShare` -> 100% strictly single [X25519MLKEM768] share,
    //     and disablePqKeyExchange=true fails closed!
    let strong_reality_cfg = Arc::new(
        ClientConfig::builder_with_provider(Arc::new(
            rustls::crypto::aws_lc_rs::randomized_provider(),
        ))
        .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])
        .expect("versions")
        .with_root_certificates(RootCertStore::empty())
        .with_no_client_auth()
        .with_client_hello_profile(ClientHelloProfile::RandomizedStrongShare)
        .with_client_hello_session_id_provider(Arc::clone(&sid_provider)),
    );
    let mut saw_strong_reality_pure_mlkem = false;
    for iter in 0..300 {
        let hello = emit_wire_hello(&strong_reality_cfg, "www.microsoft.com");
        assert_c223_invariants(
            &hello,
            &WireExpectation {
                expect_tls12: true,
                expect_tls13: true,
                disable_pq: false,
                reality: true,
                expected_alpn: &[],
                expect_psk_last: false,
            },
            iter,
        );
        let real_ks: Vec<u16> = hello
            .key_shares
            .iter()
            .map(|(g, _)| *g)
            .filter(|g| !is_grease_u16(*g))
            .collect();
        assert_eq!(
            real_ks,
            vec![0x11ec],
            "REALITY randomizedStrongShare must emit strictly single [X25519MLKEM768] share"
        );
        if hello.supported_groups.iter().any(|g| PURE_PQ_GROUPS.contains(g)) {
            saw_strong_reality_pure_mlkem = true;
        }
    }
    assert!(
        saw_strong_reality_pure_mlkem,
        "REALITY randomizedStrongShare should share full 9-group supported_groups pool"
    );

    let mut bad_strong_reality = ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::randomized_provider(),
    ))
    .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])
    .expect("versions")
    .with_root_certificates(RootCertStore::empty())
    .with_no_client_auth()
    .with_client_hello_profile(ClientHelloProfile::RandomizedStrongShare)
    .with_client_hello_session_id_provider(sid_provider);
    bad_strong_reality.disable_pq_key_exchange = true;
    assert!(
        ClientConnection::new(
            Arc::new(bad_strong_reality),
            ServerName::try_from("www.microsoft.com").expect("sni"),
        )
        .is_err(),
        "REALITY randomizedStrongShare + disablePqKeyExchange must fail closed"
    );

    // 4. Ordinary TLS `RandomizedStrongShare` still connects via HRR to a legacy X25519-only server.
    let cert =
        generate_simple_self_signed(vec!["loopback.example".to_owned()]).expect("self-signed");
    let cert_der = CertificateDer::from(cert.cert.der().to_vec());
    let key_bytes = cert.signing_key.serialize_der();
    let mut roots = RootCertStore::empty();
    roots.add(cert_der.clone()).expect("root");
    let mut x25519_only_prov = rustls::crypto::aws_lc_rs::default_provider();
    x25519_only_prov
        .kx_groups
        .retain(|g| g.name() == NamedGroup::X25519);
    let srv_x25519 = Arc::new(
        ServerConfig::builder_with_provider(Arc::new(x25519_only_prov))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .expect("versions")
            .with_no_client_auth()
            .with_single_cert(
                vec![cert_der],
                rustls::pki_types::PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key_bytes)),
            )
            .expect("cert"),
    );
    let cli_strong = Arc::new(
        ClientConfig::builder_with_provider(Arc::new(
            rustls::crypto::aws_lc_rs::randomized_provider(),
        ))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .expect("versions")
        .with_root_certificates(roots)
        .with_no_client_auth()
        .with_client_hello_profile(ClientHelloProfile::RandomizedStrongShare),
    );
    for attempt in 0..8 {
        assert_eq!(
            run_tcp_echo_handshake(
                &format!("strong-share-hrr-x25519 attempt {attempt}"),
                Arc::clone(&cli_strong),
                Arc::clone(&srv_x25519),
            ),
            HandshakeKind::FullWithHelloRetryRequest
        );
    }
}
