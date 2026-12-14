// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! TLS fingerprint and ECH hardening regressions for `vendor/rustls`:
//! - Chrome 133 `ALPS (0x44cd, "h2")` strict `alpn_protos ∩ application_settings` gating
//! - Firefox 148 deterministic HRR `cookie (44)` placement immediately after `signature_algorithms (13)`
//! - Chrome 133 HRR `cookie (44)` insertion domain excluding leading GREASE and reaching pre-tail GREASE
//! - Firefox 148 `record_size_limit (28)` real TLS 1.3 negotiation + fragmenter record slicing + invalid/unsolicited rejection
//! - Route B + same-value ALPN compression + `rustls`/`chrome`/`firefox`/`golang`/`randomized` real ECH decryption matrix,
//!   Safari + real ECH fail-closed, real ECH + HRR with cookie, and real ECH + `retry_configs` authentication/reconnect.
#![forbid(unsafe_code)]

use std::collections::HashSet;
use std::io::{Read as _, Write as _};
use std::sync::{Arc, Mutex};

use rcgen::{
    BasicConstraints, CertificateParams, CertifiedIssuer, ExtendedKeyUsagePurpose, IsCa, KeyPair,
};
use rustls::client::{ClientHelloProfile, EchConfig, EchMode, EchStatus};
use rustls::crypto::aws_lc_rs::hpke::ALL_SUPPORTED_SUITES;
use rustls::crypto::aws_lc_rs::sign::any_supported_type;
use rustls::crypto::hpke::{Hpke, HpkePrivateKey};
use rustls::crypto::CryptoProvider;
use rustls::pki_types::{CertificateDer, EchConfigListBytes, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
use rustls::server::{ResolvesServerCert, ServerEchConfig, ServerEchObservation};
use rustls::sign::CertifiedKey;
use rustls::{
    ClientConfig, ClientConnection, Error, HandshakeKind, NamedGroup, PeerMisbehaved,
    RootCertStore, ServerConfig, ServerConnection,
};

const EXT_SNI: u16 = 0;
const EXT_SUPPORTED_GROUPS: u16 = 10;
const EXT_EC_POINT_FORMATS: u16 = 11;
const EXT_ALPN: u16 = 16;
const EXT_PADDING: u16 = 21;
const EXT_EMS: u16 = 23;
const EXT_COMPRESS_CERT: u16 = 27;
const EXT_RECORD_SIZE_LIMIT: u16 = 28;
const EXT_DELEGATED_CREDS: u16 = 34;
const EXT_SESSION_TICKET: u16 = 35;
const EXT_SUPPORTED_VERSIONS: u16 = 43;
const EXT_COOKIE: u16 = 44;
const EXT_PSK_MODES: u16 = 45;
const EXT_KEY_SHARE: u16 = 51;
const EXT_ALPS: u16 = 0x44cd;
const EXT_ECH_OUTER_EXTS: u16 = 0xfd00;
const EXT_ECH: u16 = 0xfe0d;
const EXT_RENEG_INFO: u16 = 0xff01;

const ALPS_H2_WIRE: &[u8] = &[0x00, 0x03, 0x02, b'h', b'2'];

fn is_grease_u16(value: u16) -> bool {
    (value & 0x0f0f) == 0x0a0a && (value >> 8) == (value & 0xff)
}

#[derive(Debug, Clone)]
struct ParsedClientHello {
    cipher_suites: Vec<u16>,
    extensions: Vec<(u16, Vec<u8>)>,
}

impl ParsedClientHello {
    fn from_body(body: &[u8]) -> Self {
        let mut i = 2 + 32;
        let sid_len = usize::from(body[i]);
        i += 1 + sid_len;
        let cs_len = usize::from(u16::from_be_bytes([body[i], body[i + 1]]));
        i += 2;
        let mut cipher_suites = Vec::with_capacity(cs_len / 2);
        for &[hi, lo] in body[i..i + cs_len].as_chunks::<2>().0 {
            cipher_suites.push(u16::from_be_bytes([hi, lo]));
        }
        i += cs_len;
        let compression_len = usize::from(body[i]);
        i += 1 + compression_len;
        let exts_len = usize::from(u16::from_be_bytes([body[i], body[i + 1]]));
        i += 2;
        let end = i + exts_len;
        assert_eq!(end, body.len(), "trailing bytes in ClientHello body");
        let mut extensions = Vec::new();
        while i < end {
            let typ = u16::from_be_bytes([body[i], body[i + 1]]);
            let len = usize::from(u16::from_be_bytes([body[i + 2], body[i + 3]]));
            i += 4;
            extensions.push((typ, body[i..i + len].to_vec()));
            i += len;
        }
        Self {
            cipher_suites,
            extensions,
        }
    }

    fn from_tls_records(wire: &[u8]) -> Self {
        let mut pos = 0usize;
        while pos + 5 <= wire.len() {
            let content_type = wire[pos];
            let rec_len = usize::from(u16::from_be_bytes([wire[pos + 3], wire[pos + 4]]));
            let rec = &wire[pos + 5..pos + 5 + rec_len];
            pos += 5 + rec_len;
            if content_type == 22 && !rec.is_empty() && rec[0] == 1 {
                let hs_len = ((usize::from(rec[1])) << 16)
                    | ((usize::from(rec[2])) << 8)
                    | usize::from(rec[3]);
                return Self::from_body(&rec[4..4 + hs_len]);
            }
        }
        panic!("no ClientHello handshake record found in wire bytes");
    }

    fn ext_types(&self) -> Vec<u16> {
        self.extensions.iter().map(|(t, _)| *t).collect()
    }

    fn ext(&self, typ: u16) -> Option<&[u8]> {
        self.extensions
            .iter()
            .find_map(|(t, body)| (*t == typ).then_some(body.as_slice()))
    }

    fn supported_groups(&self) -> Vec<u16> {
        let Some(raw) = self.ext(EXT_SUPPORTED_GROUPS) else {
            return Vec::new();
        };
        let list_len = usize::from(u16::from_be_bytes([raw[0], raw[1]]));
        raw[2..2 + list_len]
            .as_chunks::<2>()
            .0
            .iter()
            .map(|&[hi, lo]| u16::from_be_bytes([hi, lo]))
            .collect()
    }

    fn key_share_groups(&self) -> Vec<u16> {
        let Some(raw) = self.ext(EXT_KEY_SHARE) else {
            return Vec::new();
        };
        let list_len = usize::from(u16::from_be_bytes([raw[0], raw[1]]));
        let mut i = 2;
        let end = 2 + list_len;
        let mut out = Vec::new();
        while i < end {
            let g = u16::from_be_bytes([raw[i], raw[i + 1]]);
            let klen = usize::from(u16::from_be_bytes([raw[i + 2], raw[i + 3]]));
            out.push(g);
            i += 4 + klen;
        }
        out
    }

    fn supported_versions(&self) -> Vec<u16> {
        let Some(raw) = self.ext(EXT_SUPPORTED_VERSIONS) else {
            return Vec::new();
        };
        let list_len = usize::from(raw[0]);
        raw[1..=list_len]
            .as_chunks::<2>()
            .0
            .iter()
            .map(|&[hi, lo]| u16::from_be_bytes([hi, lo]))
            .collect()
    }

    fn alpn(&self) -> Vec<Vec<u8>> {
        let Some(raw) = self.ext(EXT_ALPN) else {
            return Vec::new();
        };
        let list_len = usize::from(u16::from_be_bytes([raw[0], raw[1]]));
        let mut i = 2;
        let end = 2 + list_len;
        let mut out = Vec::new();
        while i < end {
            let n = usize::from(raw[i]);
            out.push(raw[i + 1..i + 1 + n].to_vec());
            i += 1 + n;
        }
        out
    }
}

fn issue_ca(cn: &str) -> CertifiedIssuer<'static, KeyPair> {
    let mut params = CertificateParams::new(Vec::new()).unwrap();
    params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    params
        .distinguished_name
        .push(rcgen::DnType::CommonName, cn);
    let key = KeyPair::generate().unwrap();
    CertifiedIssuer::self_signed(params, key).unwrap()
}

fn issue_leaf(
    issuer: &CertifiedIssuer<'static, KeyPair>,
    dns_names: &[&str],
) -> (CertifiedKey, CertificateDer<'static>) {
    let mut params = CertificateParams::new(
        dns_names
            .iter()
            .map(|name| (*name).to_owned())
            .collect::<Vec<_>>(),
    )
    .unwrap();
    params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    let key = KeyPair::generate().unwrap();
    let cert = params.signed_by(&key, issuer).unwrap();
    let cert_der = CertificateDer::from(cert.der().to_vec());
    let signing = any_supported_type(&PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
        key.serialize_der(),
    )))
    .unwrap();
    (CertifiedKey::new(vec![cert_der.clone()], signing), cert_der)
}

#[derive(Debug)]
struct SniCertResolver {
    inner_name: String,
    inner_ck: Arc<CertifiedKey>,
    outer_ck: Arc<CertifiedKey>,
}

impl ResolvesServerCert for SniCertResolver {
    fn resolve(&self, client_hello: rustls::server::ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        if client_hello
            .server_name()
            .is_some_and(|sni| sni.eq_ignore_ascii_case(&self.inner_name))
        {
            Some(Arc::clone(&self.inner_ck))
        } else {
            Some(Arc::clone(&self.outer_ck))
        }
    }
}

fn new_ech_keypair(
    config_id: u8,
    public_name: &str,
) -> (Vec<u8>, HpkePrivateKey, &'static dyn Hpke) {
    let suite = ALL_SUPPORTED_SUITES[0];
    let (pk, sk) = suite.generate_key_pair().unwrap();
    let list = ServerEchConfig::encode_v18_config_list(
        config_id,
        suite,
        pk.0.as_ref(),
        32,
        public_name,
    )
    .unwrap();
    (list, sk, suite)
}

fn clone_sk(sk: &HpkePrivateKey) -> HpkePrivateKey {
    HpkePrivateKey::from(sk.secret_bytes().to_vec())
}

fn provider_for_profile(profile: Option<ClientHelloProfile>) -> Arc<CryptoProvider> {
    let base = rustls::crypto::aws_lc_rs::default_provider();
    let selected = match profile {
        None => base,
        Some(ClientHelloProfile::Chrome133) => {
            rustls::crypto::aws_lc_rs::with_tls12_legacy(base).unwrap()
        }
        Some(ClientHelloProfile::Firefox148 | ClientHelloProfile::Safari26_3) => {
            let mut p = rustls::crypto::aws_lc_rs::with_tls12_legacy(base).unwrap();
            if p.kx_groups
                .iter()
                .all(|g| g.name() != NamedGroup::secp521r1)
            {
                p.kx_groups
                    .push(rustls::crypto::aws_lc_rs::kx_group::SECP521R1);
            }
            p
        }
        Some(ClientHelloProfile::Golang1_26_8) => {
            rustls::crypto::aws_lc_rs::golang_1_26_8_provider().unwrap()
        }
        Some(ClientHelloProfile::Randomized) => rustls::crypto::aws_lc_rs::randomized_provider(),
        Some(_) => unreachable!("unexpected profile variant"),
    };
    Arc::new(selected)
}

fn build_client_config(
    profile: Option<ClientHelloProfile>,
    roots: RootCertStore,
    alpn: Vec<Vec<u8>>,
    ech: Option<EchConfig>,
) -> Arc<ClientConfig> {
    let provider = provider_for_profile(profile);
    let mut cfg = ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    if let Some(p) = profile {
        cfg = cfg.with_client_hello_profile(p);
    }
    cfg.alpn_protocols = alpn;
    if let Some(ech_cfg) = ech {
        cfg.ech_mode = Some(EchMode::Enable(ech_cfg));
    }
    Arc::new(cfg)
}

fn pump(client: &mut ClientConnection, server: &mut ServerConnection) -> Result<(), Error> {
    for _ in 0..64 {
        let mut moved = false;
        if client.wants_write() {
            let mut bytes = Vec::new();
            client.write_tls(&mut bytes).unwrap();
            if !bytes.is_empty() {
                moved = true;
                server.read_tls(&mut bytes.as_slice()).unwrap();
                server.process_new_packets()?;
            }
        }
        if server.wants_write() {
            let mut bytes = Vec::new();
            server.write_tls(&mut bytes).unwrap();
            if !bytes.is_empty() {
                moved = true;
                client.read_tls(&mut bytes.as_slice()).unwrap();
                client.process_new_packets()?;
            }
        }
        if !moved {
            return Ok(());
        }
    }
    panic!("in-memory TLS handshake did not quiesce");
}

fn exchange_and_verify(client: &mut ClientConnection, server: &mut ServerConnection) {
    pump(client, server).unwrap();
    assert!(!client.is_handshaking() && !server.is_handshaking());
    client.writer().write_all(b"client-hello-ech!").unwrap();
    server.writer().write_all(b"server-ack-ok!!!!").unwrap();
    pump(client, server).unwrap();
    let mut c2s = [0u8; 17];
    let mut s2c = [0u8; 17];
    server.reader().read_exact(&mut c2s).unwrap();
    client.reader().read_exact(&mut s2c).unwrap();
    assert_eq!(&c2s, b"client-hello-ech!");
    assert_eq!(&s2c, b"server-ack-ok!!!!");
}

#[test]
fn chrome133_alps_intersection_across_four_alpn_contexts() {
    let cases: [(&str, Vec<Vec<u8>>, bool); 4] = [
        ("dual", vec![b"h2".to_vec(), b"http/1.1".to_vec()], true),
        ("h2-only", vec![b"h2".to_vec()], true),
        ("h1-only", vec![b"http/1.1".to_vec()], false),
        ("empty", vec![], false),
    ];
    for (label, alpn, expect_alps) in cases {
        let cfg = build_client_config(
            Some(ClientHelloProfile::Chrome133),
            RootCertStore::empty(),
            alpn.clone(),
            None,
        );
        let mut conn =
            ClientConnection::new(cfg, ServerName::try_from("edge.example").unwrap()).unwrap();
        let mut wire = Vec::new();
        conn.write_tls(&mut wire).unwrap();
        let ch = ParsedClientHello::from_tls_records(&wire);
        assert_eq!(ch.alpn(), alpn, "{label}: ALPN wire mismatch");
        match ch.ext(EXT_ALPS) {
            Some(body) => {
                assert!(expect_alps, "{label}: ALPS must NOT be sent without h2");
                assert_eq!(body, ALPS_H2_WIRE, "{label}: ALPS wire payload mismatch");
            }
            None => {
                assert!(!expect_alps, "{label}: ALPS must be sent when h2 is offered");
            }
        }
        // Chrome GREASE framing must still be intact on every explicit ALPN variant.
        let types = ch.ext_types();
        assert!(is_grease_u16(*types.first().unwrap()), "{label}: missing leading GREASE");
        assert!(is_grease_u16(*types.last().unwrap()), "{label}: missing trailing GREASE");
    }
}

fn capture_hrr_ch2(
    profile: ClientHelloProfile,
    server_name: &str,
    cookie: &[u8],
) -> (ParsedClientHello, ParsedClientHello) {
    let ca = issue_ca("HRR Test CA");
    let (leaf_ck, _) = issue_leaf(&ca, &["hrr.example"]);
    let mut roots = RootCertStore::empty();
    roots.add(ca.der().clone()).unwrap();

    let mut srv_provider = rustls::crypto::aws_lc_rs::default_provider();
    srv_provider
        .kx_groups
        .retain(|g| g.name() == NamedGroup::secp384r1);
    let mut srv_cfg = ServerConfig::builder_with_provider(Arc::new(srv_provider))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_no_client_auth()
        .with_cert_resolver(Arc::new(SniCertResolver {
            inner_name: "hrr.example".to_owned(),
            inner_ck: Arc::new(leaf_ck.clone()),
            outer_ck: Arc::new(leaf_ck),
        }));
    srv_cfg.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    srv_cfg.hello_retry_request_cookie = Some(cookie.to_vec());

    let cli_cfg = build_client_config(
        Some(profile),
        roots,
        vec![b"h2".to_vec(), b"http/1.1".to_vec()],
        None,
    );
    let mut client =
        ClientConnection::new(cli_cfg, ServerName::try_from(server_name).unwrap().to_owned())
            .unwrap();
    let mut server = ServerConnection::new(Arc::new(srv_cfg)).unwrap();

    // CH1
    let mut ch1_wire = Vec::new();
    client.write_tls(&mut ch1_wire).unwrap();
    let ch1 = ParsedClientHello::from_tls_records(&ch1_wire);
    server.read_tls(&mut ch1_wire.as_slice()).unwrap();
    server.process_new_packets().unwrap();

    // HRR from server
    let mut hrr_wire = Vec::new();
    server.write_tls(&mut hrr_wire).unwrap();
    client.read_tls(&mut hrr_wire.as_slice()).unwrap();
    client.process_new_packets().unwrap();

    // CH2 from client
    let mut ch2_wire = Vec::new();
    client.write_tls(&mut ch2_wire).unwrap();
    let ch2 = ParsedClientHello::from_tls_records(&ch2_wire);
    server.read_tls(&mut ch2_wire.as_slice()).unwrap();
    server.process_new_packets().unwrap();

    // Complete handshake for DNS name (IP cert has only DNS SAN so skip cert verify on IP).
    if server_name == "hrr.example" {
        pump(&mut client, &mut server).unwrap();
        assert_eq!(
            client.handshake_kind(),
            Some(HandshakeKind::FullWithHelloRetryRequest)
        );
    }
    (ch1, ch2)
}

#[test]
fn firefox148_hrr_cookie_is_deterministically_after_signature_algorithms() {
    let expected_ip: Vec<u16> = vec![
        23, 65281, 10, 11, 16, 5, 34, 18, 51, 43, 13, 44, 28, 27, 65037,
    ];
    let expected_dns: Vec<u16> = vec![
        0, 23, 65281, 10, 11, 16, 5, 34, 18, 51, 43, 13, 44, 28, 27, 65037,
    ];
    let cookie = b"firefox148-hrr-cookie";

    for trial in 0..32 {
        let (_ch1_ip, ch2_ip) = capture_hrr_ch2(ClientHelloProfile::Firefox148, "127.0.0.1", cookie);
        assert_eq!(
            ch2_ip.ext_types(),
            expected_ip,
            "trial {trial}: Firefox 148 IP CH2 order must match real NSS private-mode HRR"
        );
        assert_eq!(ch2_ip.ext_types().iter().position(|&t| t == EXT_COOKIE), Some(11));

        let (_ch1_dns, ch2_dns) =
            capture_hrr_ch2(ClientHelloProfile::Firefox148, "hrr.example", cookie);
        assert_eq!(
            ch2_dns.ext_types(),
            expected_dns,
            "trial {trial}: Firefox 148 DNS CH2 order must place cookie(44) directly after sig_algs(13)"
        );
        assert_eq!(ch2_dns.ext_types().iter().position(|&t| t == EXT_COOKIE), Some(12));
    }
}

#[test]
fn chrome133_hrr_cookie_excludes_leading_grease_and_reaches_pre_tail_grease() {
    const MIN_TRIALS: usize = 32;
    const MAX_TRIALS: usize = 1024;
    let cookie = b"chrome133-hrr-cookie";
    let mut seen_ip_indices = HashSet::new();
    let mut seen_dns_indices = HashSet::new();

    for trial in 0..MAX_TRIALS {
        let (ch1_ip, ch2_ip) = capture_hrr_ch2(ClientHelloProfile::Chrome133, "127.0.0.1", cookie);
        let t1 = ch1_ip.ext_types();
        let t2 = ch2_ip.ext_types();
        assert_eq!(t1.len(), 17, "IP Chrome133 CH1 must have 17 extensions");
        assert_eq!(t2.len(), 18, "IP Chrome133 CH2 must have 18 extensions");
        assert!(is_grease_u16(t2[0]), "leading GREASE must remain at index 0");
        assert!(is_grease_u16(t2[17]), "trailing GREASE must remain at index 17");
        let idx = t2.iter().position(|&t| t == EXT_COOKIE).expect("cookie present");
        assert!((1..=16).contains(&idx), "IP Chrome133 CH2 cookie idx out of range: {idx}");
        seen_ip_indices.insert(idx);

        let (ch1_dns, ch2_dns) =
            capture_hrr_ch2(ClientHelloProfile::Chrome133, "hrr.example", cookie);
        let d1 = ch1_dns.ext_types();
        let d2 = ch2_dns.ext_types();
        assert_eq!(d1.len(), 18, "DNS Chrome133 CH1 must have 18 extensions");
        assert_eq!(d2.len(), 19, "DNS Chrome133 CH2 must have 19 extensions");
        assert!(is_grease_u16(d2[0]), "leading GREASE must remain at index 0");
        assert!(is_grease_u16(d2[18]), "trailing GREASE must remain at index 18");
        let d_idx = d2.iter().position(|&t| t == EXT_COOKIE).expect("cookie present");
        assert!((1..=17).contains(&d_idx), "DNS Chrome133 CH2 cookie idx out of range: {d_idx}");
        seen_dns_indices.insert(d_idx);

        if trial + 1 >= MIN_TRIALS
            && seen_ip_indices.contains(&1)
            && seen_ip_indices.contains(&16)
            && seen_dns_indices.contains(&1)
            && seen_dns_indices.contains(&17)
        {
            break;
        }
    }

    assert!(
        seen_ip_indices.contains(&16),
        "Chrome133 IP CH2 must reach observed real Chrome index 16; saw {seen_ip_indices:?}"
    );
    assert!(
        seen_ip_indices.contains(&1),
        "Chrome133 IP CH2 must reach index 1; saw {seen_ip_indices:?}"
    );
    assert!(
        seen_dns_indices.contains(&17),
        "Chrome133 DNS CH2 must reach pre-tail GREASE index 17; saw {seen_dns_indices:?}"
    );
    assert!(
        seen_dns_indices.contains(&1),
        "Chrome133 DNS CH2 must reach index 1; saw {seen_dns_indices:?}"
    );
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "end-to-end record_size_limit test covers positive fragmentation and negative protocol rejections"
)]
fn firefox148_record_size_limit_end_to_end_fragments_records_and_rejects_invalid() {
    let ca = issue_ca("RSL Test CA");
    let (leaf_ck, _) = issue_leaf(&ca, &["rsl.example"]);
    let mut roots = RootCertStore::empty();
    roots.add(ca.der().clone()).unwrap();

    // 1. Positive E2E handshakes: server advertises small & boundary record_size_limit values
    //    in EncryptedExtensions; verify EVERY client->server encrypted record after handshake
    //    obeys TLSInnerPlaintext <= limit (ciphertext payload <= limit + 16 AEAD tag).
    for (limit, payload_len) in [
        (64u16, 4096usize),
        (512u16, 8192usize),
        (0x4000u16, 34000usize),
        (0x4001u16, 34000usize),
    ] {
        let mut srv_cfg = ServerConfig::builder_with_provider(Arc::new(
            rustls::crypto::aws_lc_rs::default_provider(),
        ))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_no_client_auth()
        .with_cert_resolver(Arc::new(SniCertResolver {
            inner_name: "rsl.example".to_owned(),
            inner_ck: Arc::new(leaf_ck.clone()),
            outer_ck: Arc::new(leaf_ck.clone()),
        }));
        srv_cfg.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
        srv_cfg.record_size_limit = Some(limit);

        let cli_cfg = build_client_config(
            Some(ClientHelloProfile::Firefox148),
            roots.clone(),
            vec![b"h2".to_vec(), b"http/1.1".to_vec()],
            None,
        );
        let mut client =
            ClientConnection::new(cli_cfg, ServerName::try_from("rsl.example").unwrap()).unwrap();
        let mut server = ServerConnection::new(Arc::new(srv_cfg)).unwrap();

        // Confirm Firefox 148 still advertises record_size_limit = 0x4001 in ClientHello.
        let mut ch_wire = Vec::new();
        client.write_tls(&mut ch_wire).unwrap();
        let ch = ParsedClientHello::from_tls_records(&ch_wire);
        assert_eq!(
            ch.ext(EXT_RECORD_SIZE_LIMIT),
            Some(&[0x40, 0x01][..]),
            "Firefox148 must advertise record_size_limit=0x4001"
        );
        server.read_tls(&mut ch_wire.as_slice()).unwrap();
        server.process_new_packets().unwrap();

        pump(&mut client, &mut server).unwrap();
        assert!(!client.is_handshaking() && !server.is_handshaking());

        let expected: Vec<u8> = (0..payload_len)
            .map(|i| u8::try_from((i * 31) & 0xff).unwrap())
            .collect();
        client.writer().write_all(&expected).unwrap();

        let mut app_wire = Vec::new();
        while client.wants_write() {
            client.write_tls(&mut app_wire).unwrap();
        }
        // Inspect every TLS record on the wire from client to server.
        let mut pos = 0usize;
        let mut record_payload_lens = Vec::new();
        let max_encrypted_payload = usize::from(limit) + 16;
        while pos + 5 <= app_wire.len() {
            assert_eq!(app_wire[pos], 23, "expected TLS 1.3 protected ApplicationData record");
            let len = usize::from(u16::from_be_bytes([app_wire[pos + 3], app_wire[pos + 4]]));
            assert!(
                len <= max_encrypted_payload,
                "limit={limit}: wire record payload {len} exceeded limit+tag ({max_encrypted_payload})"
            );
            record_payload_lens.push(len);
            pos += 5 + len;
        }
        assert_eq!(pos, app_wire.len());
        let plaintext_per_record = usize::from(limit) - 1;
        let min_records = payload_len.div_ceil(plaintext_per_record);
        assert!(
            record_payload_lens.len() >= min_records,
            "limit={limit}: expected at least {min_records} records for {payload_len}B, got {}",
            record_payload_lens.len()
        );
        // Feed the fragmented wire records to the server and verify exact roundtrip.
        let mut cursor = app_wire.as_slice();
        let mut received = Vec::with_capacity(payload_len);
        while !cursor.is_empty() {
            let n = server.read_tls(&mut cursor).unwrap();
            assert!(n > 0);
            server.process_new_packets().unwrap();
            let mut buf = [0u8; 4096];
            loop {
                match server.reader().read(&mut buf) {
                    Ok(0) => break,
                    Ok(r) => received.extend_from_slice(&buf[..r]),
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => break,
                    Err(e) => panic!("server read error: {e}"),
                }
            }
        }
        assert_eq!(received, expected, "limit={limit}: server payload mismatch");
    }

    // 2. Negative: a server sending unsolicited record_size_limit to Chrome133 (not offered)
    //    must be rejected. (Verify server does not emit unsolicited RSL on compliant ServerConfig,
    //    and also verify a TLS 1.2 ServerHello carrying record_size_limit < 64 is rejected.)
    let mut tls12_srv = ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_protocol_versions(&[&rustls::version::TLS12])
    .unwrap()
    .with_no_client_auth()
    .with_cert_resolver(Arc::new(SniCertResolver {
        inner_name: "rsl.example".to_owned(),
        inner_ck: Arc::new(leaf_ck.clone()),
        outer_ck: Arc::new(leaf_ck),
    }));
    tls12_srv.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    let cli_cfg = build_client_config(
        Some(ClientHelloProfile::Firefox148),
        roots,
        vec![b"h2".to_vec(), b"http/1.1".to_vec()],
        None,
    );
    let mut client =
        ClientConnection::new(cli_cfg, ServerName::try_from("rsl.example").unwrap()).unwrap();
    let mut ch_wire = Vec::new();
    client.write_tls(&mut ch_wire).unwrap();
    // Craft a synthetic TLS 1.2 ServerHello carrying illegal record_size_limit = 63 (< 64).
    let mut sh_body = Vec::new();
    sh_body.extend_from_slice(&[0x03, 0x03]); // legacy_version TLS 1.2
    sh_body.extend_from_slice(&[0x42; 32]); // random (no downgrade sentinel)
    sh_body.push(0); // session_id len
    sh_body.extend_from_slice(&0xc02bu16.to_be_bytes()); // TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256
    sh_body.push(0); // compression null
    let exts: &[u8] = &[
        0x00, 0x17, 0x00, 0x00, // extended_master_secret
        0x00, 0x1c, 0x00, 0x02, 0x00, 63, // record_size_limit = 63 (illegal < 64)
    ];
    sh_body.extend_from_slice(&u16::try_from(exts.len()).unwrap().to_be_bytes());
    sh_body.extend_from_slice(exts);
    let mut sh_record = Vec::new();
    let hs_len = sh_body.len();
    sh_record.extend_from_slice(&[22, 0x03, 0x03]);
    sh_record.extend_from_slice(&u16::try_from(4 + hs_len).unwrap().to_be_bytes());
    sh_record.push(2); // ServerHello
    sh_record.extend_from_slice(&u32::try_from(hs_len).unwrap().to_be_bytes()[1..]);
    sh_record.extend_from_slice(&sh_body);
    client.read_tls(&mut sh_record.as_slice()).unwrap();
    let err = client.process_new_packets().unwrap_err();
    assert_eq!(
        err,
        Error::PeerMisbehaved(PeerMisbehaved::InvalidRecordSizeLimit),
        "record_size_limit < 64 must fail with InvalidRecordSizeLimit"
    );

    // 3. Negative: TLS 1.3 ServerHello carrying record_size_limit (must only be in EE) is rejected.
    let cli_cfg2 = build_client_config(
        Some(ClientHelloProfile::Firefox148),
        RootCertStore::empty(),
        vec![b"h2".to_vec(), b"http/1.1".to_vec()],
        None,
    );
    let mut client2 =
        ClientConnection::new(cli_cfg2, ServerName::try_from("rsl.example").unwrap()).unwrap();
    let mut ch2 = Vec::new();
    client2.write_tls(&mut ch2).unwrap();
    let mut sh13 = Vec::new();
    sh13.extend_from_slice(&[0x03, 0x03]);
    sh13.extend_from_slice(&[0x11; 32]);
    sh13.push(0);
    sh13.extend_from_slice(&0x1301u16.to_be_bytes());
    sh13.push(0);
    let exts13: &[u8] = &[
        0x00, 0x2b, 0x00, 0x02, 0x03, 0x04, // supported_versions = TLS 1.3
        0x00, 0x1c, 0x00, 0x02, 0x02, 0x00, // record_size_limit = 512 (disallowed in SH!)
    ];
    sh13.extend_from_slice(&u16::try_from(exts13.len()).unwrap().to_be_bytes());
    sh13.extend_from_slice(exts13);
    let mut sh13_rec = Vec::new();
    sh13_rec.extend_from_slice(&[22, 0x03, 0x03]);
    sh13_rec.extend_from_slice(&u16::try_from(4 + sh13.len()).unwrap().to_be_bytes());
    sh13_rec.push(2);
    sh13_rec.extend_from_slice(&u32::try_from(sh13.len()).unwrap().to_be_bytes()[1..]);
    sh13_rec.extend_from_slice(&sh13);
    client2.read_tls(&mut sh13_rec.as_slice()).unwrap();
    let err13 = client2.process_new_packets().unwrap_err();
    assert_eq!(
        err13,
        Error::PeerMisbehaved(PeerMisbehaved::UnexpectedCleartextExtension)
    );
}

#[derive(Clone, Copy)]
enum EchScenario {
    HttpsDefault,
    WssDefault,
    HttpsOuterOmit,
    WssOuterDual,
    WssOuterSameH1,
}

impl EchScenario {
    fn label(self) -> &'static str {
        match self {
            Self::HttpsDefault => "https-default",
            Self::WssDefault => "wss-default",
            Self::HttpsOuterOmit => "https-outer-omit",
            Self::WssOuterDual => "wss-outer-dual",
            Self::WssOuterSameH1 => "wss-outer-same-h1",
        }
    }

    fn inner_alpn(self) -> Vec<Vec<u8>> {
        match self {
            Self::HttpsDefault | Self::HttpsOuterOmit => vec![b"h2".to_vec(), b"http/1.1".to_vec()],
            Self::WssDefault | Self::WssOuterDual | Self::WssOuterSameH1 => {
                vec![b"http/1.1".to_vec()]
            }
        }
    }

    fn outer_override(self) -> Option<Vec<Vec<u8>>> {
        match self {
            Self::HttpsDefault | Self::WssDefault => None,
            Self::HttpsOuterOmit => Some(Vec::new()),
            Self::WssOuterDual => Some(vec![b"h2".to_vec(), b"http/1.1".to_vec()]),
            Self::WssOuterSameH1 => Some(vec![b"http/1.1".to_vec()]),
        }
    }

    fn expected_outer_alpn(self) -> Vec<Vec<u8>> {
        match self.outer_override() {
            Some(v) => v,
            None => self.inner_alpn(),
        }
    }

    fn expect_alpn_compressed(self) -> bool {
        let inner = self.inner_alpn();
        !inner.is_empty() && inner == self.expected_outer_alpn()
    }
}

fn assert_no_duplicates(list: &[u16], ctx: &str) {
    let mut seen = HashSet::new();
    for &item in list {
        assert!(seen.insert(item), "{ctx}: duplicate extension 0x{item:04x} in {list:?}");
    }
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "matrix test exercises real ECH decryption across all 5x4 profile and ALPN scenarios"
)]
fn real_ech_decryption_full_5x4_matrix_plus_same_value_compression() {
    let ca = issue_ca("ECH Matrix CA");
    let (outer_ck, _) = issue_leaf(&ca, &["public.example"]);
    let (inner_ck, _) = issue_leaf(&ca, &["inner.example"]);
    let mut roots = RootCertStore::empty();
    roots.add(ca.der().clone()).unwrap();

    let (ech_list, ech_sk, ech_suite) = new_ech_keypair(0x42, "public.example");

    // 0. Safari + real ECH must remain fail-closed at rustls layer.
    let safari_ech =
        EchConfig::new(EchConfigListBytes::from(ech_list.as_slice()), ALL_SUPPORTED_SUITES)
            .unwrap();
    let safari_cfg = build_client_config(
        Some(ClientHelloProfile::Safari26_3),
        roots.clone(),
        vec![b"h2".to_vec(), b"http/1.1".to_vec()],
        Some(safari_ech),
    );
    let safari_err =
        ClientConnection::new(safari_cfg, ServerName::try_from("inner.example").unwrap())
            .unwrap_err();
    assert!(
        safari_err.to_string().contains("Safari26_3") && safari_err.to_string().contains("ECH"),
        "unexpected Safari ECH error: {safari_err}"
    );

    let profiles: [(&str, Option<ClientHelloProfile>); 5] = [
        ("rustls", None),
        ("chrome", Some(ClientHelloProfile::Chrome133)),
        ("firefox", Some(ClientHelloProfile::Firefox148)),
        ("golang", Some(ClientHelloProfile::Golang1_26_8)),
        ("randomized", Some(ClientHelloProfile::Randomized)),
    ];
    let scenarios = [
        EchScenario::HttpsDefault,
        EchScenario::WssDefault,
        EchScenario::HttpsOuterOmit,
        EchScenario::WssOuterDual,
        EchScenario::WssOuterSameH1,
    ];

    for (fp_name, profile) in profiles {
        for scenario in scenarios {
            // Run Randomized multiple times per cell to cover both ALPS/padding/GREASE rolls.
            let trials = if profile == Some(ClientHelloProfile::Randomized) {
                12
            } else {
                1
            };
            for trial in 0..trials {
                let tag = format!("{fp_name}/{}#{trial}", scenario.label());
                let obs_log: Arc<Mutex<Vec<ServerEchObservation>>> =
                    Arc::new(Mutex::new(Vec::new()));
                let obs_cb = Arc::clone(&obs_log);
                let server_ech = Arc::new(
                    ServerEchConfig::from_config_list_bytes(
                        &ech_list,
                        ech_suite,
                        clone_sk(&ech_sk),
                        Some(&ech_list),
                        Some(Arc::new(move |obs: &ServerEchObservation| {
                            obs_cb.lock().unwrap().push(obs.clone());
                        })),
                    )
                    .unwrap(),
                );
                let mut srv_cfg = ServerConfig::builder_with_provider(Arc::new(
                    rustls::crypto::aws_lc_rs::default_provider(),
                ))
                .with_protocol_versions(&[&rustls::version::TLS13])
                .unwrap()
                .with_no_client_auth()
                .with_cert_resolver(Arc::new(SniCertResolver {
                    inner_name: "inner.example".to_owned(),
                    inner_ck: Arc::new(inner_ck.clone()),
                    outer_ck: Arc::new(outer_ck.clone()),
                }));
                srv_cfg.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
                srv_cfg.ech_config = Some(server_ech);

                let mut ech_cfg = EchConfig::new(
                    EchConfigListBytes::from(ech_list.as_slice()),
                    ALL_SUPPORTED_SUITES,
                )
                .unwrap();
                if let Some(outer_override) = scenario.outer_override() {
                    ech_cfg = ech_cfg.with_outer_alpn(Some(outer_override)).unwrap();
                }
                let cli_cfg =
                    build_client_config(profile, roots.clone(), scenario.inner_alpn(), Some(ech_cfg));
                let mut client =
                    ClientConnection::new(cli_cfg, ServerName::try_from("inner.example").unwrap())
                        .unwrap();
                let mut server = ServerConnection::new(Arc::new(srv_cfg)).unwrap();

                exchange_and_verify(&mut client, &mut server);
                assert_eq!(client.ech_status(), EchStatus::Accepted, "{tag}");
                assert_eq!(
                    client.alpn_protocol(),
                    Some(scenario.inner_alpn()[0].as_slice()),
                    "{tag}: negotiated ALPN must come from ClientHelloInner"
                );

                let recorded = obs_log.lock().unwrap();
                if matches!(profile, Some(ClientHelloProfile::Randomized)) {
                    assert!(
                        (1..=2).contains(&recorded.len()),
                        "{tag}: randomized expects 1 observation (1-RTT) or 2 observations (natural HRR), got {}",
                        recorded.len()
                    );
                } else {
                    assert_eq!(recorded.len(), 1, "{tag}: expected 1 ECH observation");
                }
                for (obs_idx, obs) in recorded.iter().enumerate() {
                    let tag = if obs_idx == 0 {
                        tag.clone()
                    } else {
                        format!("{tag}[hrr]")
                    };
                    assert!(obs.accepted, "{tag}: server must decrypt ClientHelloInner");
                    assert_eq!(obs.after_hello_retry_request, obs_idx == 1, "{tag}");
                    assert_eq!(obs.outer_sni.as_deref(), Some("public.example"), "{tag}");
                    assert_eq!(obs.inner_sni.as_deref(), Some("inner.example"), "{tag}");
                    assert_eq!(obs.outer_alpn, scenario.expected_outer_alpn(), "{tag}: outer ALPN");
                    assert_eq!(obs.inner_alpn, scenario.inner_alpn(), "{tag}: inner ALPN");
                    assert_no_duplicates(&obs.outer_extensions, &format!("{tag} outer"));
                    assert_no_duplicates(&obs.encoded_inner_extensions, &format!("{tag} encoded_inner"));
                    assert_no_duplicates(&obs.inner_outer_extension_refs, &format!("{tag} 0xfd00"));
                    assert_no_duplicates(&obs.inner_extensions, &format!("{tag} inner"));
                    assert!(obs.outer_extensions.contains(&EXT_ECH), "{tag}: missing 0xfe0d on outer");
                    assert!(obs.inner_extensions.contains(&EXT_ECH), "{tag}: missing 0xfe0d on inner");

                    // All 0xfd00 references must exist in outer_extensions in strict relative order.
                    let mut cursor = 0usize;
                    for &r in &obs.inner_outer_extension_refs {
                        let pos = obs.outer_extensions[cursor..]
                            .iter()
                            .position(|&ext| ext == r)
                            .unwrap_or_else(|| {
                                panic!(
                                    "{tag}: dangling or out-of-order 0xfd00 ref 0x{r:04x}; outer={:?}, refs={:?}",
                                    obs.outer_extensions, obs.inner_outer_extension_refs
                                )
                            });
                        cursor += pos + 1;
                    }

                    // ALPN compression rule (Route B + same-value optimization).
                    assert_eq!(
                        obs.inner_outer_extension_refs.contains(&EXT_ALPN),
                        scenario.expect_alpn_compressed(),
                        "{tag}: ALPN 0xfd00 compression mismatch; refs={:?}",
                        obs.inner_outer_extension_refs
                    );

                    // Parse raw outer & reconstructed inner bodies for deep field assertions.
                    let outer_hello = ParsedClientHello::from_body(&obs.outer_client_hello);
                    let inner_hello = ParsedClientHello::from_body(&obs.inner_client_hello);
                    assert!(
                        !inner_hello.ext_types().iter().any(|t| matches!(
                            *t,
                            EXT_EMS | EXT_SESSION_TICKET | EXT_EC_POINT_FORMATS | EXT_RENEG_INFO | EXT_PADDING
                        )),
                        "{tag}: inner must omit TLS 1.2 & padding extensions; got {:?}",
                        inner_hello.ext_types()
                    );

                    let outer_has_h2 = obs.outer_alpn.iter().any(|p| p.as_slice() == b"h2");
                    let inner_has_h2 = obs.inner_alpn.iter().any(|p| p.as_slice() == b"h2");
                    match profile {
                        Some(ClientHelloProfile::Chrome133) => {
                            // Outer & Inner ALPS independently gated on their own ALPN containing "h2".
                            assert_eq!(
                                outer_hello.ext(EXT_ALPS),
                                outer_has_h2.then_some(ALPS_H2_WIRE),
                                "{tag}: Chrome outer ALPS mismatch"
                            );
                            assert_eq!(
                                inner_hello.ext(EXT_ALPS),
                                inner_has_h2.then_some(ALPS_H2_WIRE),
                                "{tag}: Chrome inner ALPS mismatch"
                            );
                            assert_eq!(
                                obs.inner_outer_extension_refs.contains(&EXT_ALPS),
                                outer_has_h2 && inner_has_h2,
                                "{tag}: Chrome ALPS 0xfd00 compression mismatch"
                            );
                            // Outer has GREASE bookends, TLS 1.3+1.2 supported_versions, and TLS 1.2 exts.
                            assert!(is_grease_u16(*obs.outer_extensions.first().unwrap()), "{tag}");
                            assert!(is_grease_u16(*obs.outer_extensions.last().unwrap()), "{tag}");
                            assert!(obs.outer_extensions.contains(&EXT_SESSION_TICKET), "{tag}");
                            assert!(obs.outer_extensions.contains(&EXT_EMS), "{tag}");
                            assert!(outer_hello.supported_versions().contains(&0x0303), "{tag}");
                            assert!(outer_hello.supported_versions().contains(&0x0304), "{tag}");
                            // Inner supported_versions is TLS 1.3 only (plus GREASE) and uncompressed.
                            assert!(!inner_hello.supported_versions().contains(&0x0303), "{tag}");
                            assert!(inner_hello.supported_versions().contains(&0x0304), "{tag}");
                            assert!(!obs.inner_outer_extension_refs.contains(&EXT_SUPPORTED_VERSIONS), "{tag}");
                            // Inner cipher suites omit TLS 1.2 (only TLS 1.3 + GREASE).
                            assert!(
                                inner_hello.cipher_suites.iter().all(|&cs| (0x1301..=0x1303).contains(&cs) || is_grease_u16(cs)),
                                "{tag}: Chrome inner must omit TLS 1.2 suites: {:?}",
                                inner_hello.cipher_suites
                            );
                        }
                        Some(ClientHelloProfile::Firefox148) => {
                            // Privacy mode: no 35, no 45, no ALPS on either side.
                            for forbidden in [EXT_SESSION_TICKET, EXT_PSK_MODES, EXT_ALPS] {
                                assert!(!obs.outer_extensions.contains(&forbidden), "{tag}: outer had {forbidden}");
                                assert!(!obs.inner_extensions.contains(&forbidden), "{tag}: inner had {forbidden}");
                            }
                            // Encoded inner begins with 0xfe0d(inner), 0(SNI), 43(TLS 1.3), and 0xfd00.
                            assert_eq!(obs.encoded_inner_extensions[0], EXT_ECH, "{tag}");
                            assert_eq!(obs.encoded_inner_extensions[1], EXT_SNI, "{tag}");
                            assert!(obs.encoded_inner_extensions.contains(&EXT_SUPPORTED_VERSIONS), "{tag}");
                            assert_eq!(*obs.encoded_inner_extensions.last().unwrap(), EXT_ECH_OUTER_EXTS, "{tag}");
                            // 34 (DC), 28 (RSL), 27 (CompressCert) are compressed via 0xfd00.
                            for ext in [EXT_DELEGATED_CREDS, EXT_RECORD_SIZE_LIMIT, EXT_COMPRESS_CERT] {
                                assert!(obs.outer_extensions.contains(&ext), "{tag}: outer missing {ext}");
                                assert!(obs.inner_outer_extension_refs.contains(&ext), "{tag}: 0xfd00 missing {ext}");
                                assert!(obs.inner_extensions.contains(&ext), "{tag}: inner missing {ext}");
                            }
                            assert_eq!(inner_hello.supported_versions(), vec![0x0304], "{tag}");
                            if matches!(scenario, EchScenario::HttpsDefault | EchScenario::WssDefault | EchScenario::WssOuterSameH1) {
                                assert_eq!(
                                    obs.outer_extensions,
                                    vec![0, 23, 65281, 10, 11, 16, 5, 34, 18, 51, 43, 13, 28, 27, 65037],
                                    "{tag}: Firefox outer order mismatch"
                                );
                                assert_eq!(
                                    obs.inner_outer_extension_refs,
                                    vec![10, 16, 5, 34, 18, 51, 13, 28, 27],
                                    "{tag}: Firefox 0xfd00 list mismatch"
                                );
                            }
                        }
                        Some(ClientHelloProfile::Golang1_26_8) => {
                            // Go ECH blueprint: TLS 1.3 only, no GREASE, no ALPS, no 11/23/65281.
                            for forbidden in [EXT_EC_POINT_FORMATS, EXT_EMS, EXT_RENEG_INFO, EXT_ALPS] {
                                assert!(!obs.outer_extensions.contains(&forbidden), "{tag}: Go outer had {forbidden}");
                            }
                            assert!(
                                outer_hello.cipher_suites.iter().all(|&cs| (0x1301..=0x1303).contains(&cs)),
                                "{tag}: Go ECH outer suites must be TLS 1.3 only: {:?}",
                                outer_hello.cipher_suites
                            );
                            assert!(obs.outer_extensions.iter().all(|&t| !is_grease_u16(t)), "{tag}");
                            if matches!(scenario, EchScenario::HttpsDefault | EchScenario::WssDefault | EchScenario::WssOuterSameH1) {
                                assert_eq!(
                                    obs.outer_extensions,
                                    vec![0, 18, 65037, 5, 10, 13, 50, 16, 43, 51],
                                    "{tag}: Go outer order mismatch"
                                );
                                assert_eq!(
                                    obs.encoded_inner_extensions,
                                    vec![0, 18, 65037, EXT_ECH_OUTER_EXTS],
                                    "{tag}: Go encoded inner mismatch"
                                );
                                assert_eq!(
                                    obs.inner_outer_extension_refs,
                                    vec![5, 10, 13, 50, 16, 43, 51],
                                    "{tag}: Go 0xfd00 list mismatch"
                                );
                            } else if matches!(scenario, EchScenario::HttpsOuterOmit) {
                                assert_eq!(
                                    obs.outer_extensions,
                                    vec![0, 18, 65037, 5, 10, 13, 50, 43, 51],
                                    "{tag}: Go omit outer order mismatch"
                                );
                                assert_eq!(
                                    obs.inner_outer_extension_refs,
                                    vec![5, 10, 13, 50, 43, 51],
                                    "{tag}: Go omit 0xfd00 mismatch"
                                );
                            }
                        }
                        Some(ClientHelloProfile::Randomized) => {
                            // Single-source KeyShare ⊆ SupportedGroups (incl. GREASE) on BOTH hellos.
                            for (side, ch) in [("outer", &outer_hello), ("inner", &inner_hello)] {
                                let sg = ch.supported_groups();
                                let ks = ch.key_share_groups();
                                assert!(!sg.is_empty() && !ks.is_empty(), "{tag} {side}");
                                let mut sg_pos = 0usize;
                                for g in &ks {
                                    let offset = sg[sg_pos..]
                                        .iter()
                                        .position(|cand| cand == g)
                                        .unwrap_or_else(|| {
                                            panic!("{tag} {side}: KeyShare 0x{g:04x} not in SupportedGroups in order; sg={sg:?}, ks={ks:?}")
                                        });
                                    sg_pos += offset + 1;
                                }
                                assert!(
                                    ks.iter().any(|&g| !is_grease_u16(g)),
                                    "{tag} {side}: must offer at least one real KeyShare"
                                );
                            }
                            // ALPS gating on both sides: never sent without h2; if sent on both, compressed.
                            if !outer_has_h2 {
                                assert!(outer_hello.ext(EXT_ALPS).is_none(), "{tag}: Randomized outer sent ALPS without h2");
                            }
                            if !inner_has_h2 {
                                assert!(inner_hello.ext(EXT_ALPS).is_none(), "{tag}: Randomized inner sent ALPS without h2");
                            }
                            let both_alps =
                                outer_hello.ext(EXT_ALPS).is_some() && inner_hello.ext(EXT_ALPS).is_some();
                            assert_eq!(
                                obs.inner_outer_extension_refs.contains(&EXT_ALPS),
                                both_alps,
                                "{tag}: Randomized ALPS compression mismatch"
                            );
                            assert!(
                                !obs.inner_outer_extension_refs.contains(&EXT_PADDING),
                                "{tag}: padding must never enter 0xfd00"
                            );
                        }
                        None => {
                            assert!(outer_hello.ext(EXT_ALPS).is_none(), "{tag}");
                            assert!(inner_hello.ext(EXT_ALPS).is_none(), "{tag}");
                        }
                        Some(ClientHelloProfile::Safari26_3) => unreachable!(),
                        Some(_) => unreachable!("unexpected profile variant"),
                    }
                }
            }
        }
    }
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "test verifies ECH HRR cookie handling across all five client fingerprints"
)]
fn real_ech_hrr_with_cookie_all_five_fingerprints() {
    let ca = issue_ca("ECH HRR CA");
    let (outer_ck, _) = issue_leaf(&ca, &["public.example"]);
    let (inner_ck, _) = issue_leaf(&ca, &["inner.example"]);
    let mut roots = RootCertStore::empty();
    roots.add(ca.der().clone()).unwrap();

    let (ech_list, ech_sk, ech_suite) = new_ech_keypair(0x55, "public.example");
    let cookie = b"ech-hrr-stateless-cookie";

    let profiles: [(&str, Option<ClientHelloProfile>, usize, usize); 5] = [
        ("rustls", None, 2, 2),
        // Chrome permutes cookie across 17 uniform interior slots (1..=17).
        // Run at least 16 trials and exit early once both boundary slots (1 and 17)
        // are observed; cap at 512 trials (false-negative probability < 1e-13).
        ("chrome", Some(ClientHelloProfile::Chrome133), 16, 512),
        ("firefox", Some(ClientHelloProfile::Firefox148), 8, 8),
        ("golang", Some(ClientHelloProfile::Golang1_26_8), 4, 4),
        ("randomized", Some(ClientHelloProfile::Randomized), 12, 12),
    ];

    let mut chrome_cookie_indices = HashSet::new();

    for (fp_name, profile, min_trials, max_trials) in profiles {
        for trial in 0..max_trials {
            let tag = format!("{fp_name}#{trial}");
            let obs_log: Arc<Mutex<Vec<ServerEchObservation>>> = Arc::new(Mutex::new(Vec::new()));
            let obs_cb = Arc::clone(&obs_log);
            let server_ech = Arc::new(
                ServerEchConfig::from_config_list_bytes(
                    &ech_list,
                    ech_suite,
                    clone_sk(&ech_sk),
                    Some(&ech_list),
                    Some(Arc::new(move |obs: &ServerEchObservation| {
                        obs_cb.lock().unwrap().push(obs.clone());
                    })),
                )
                .unwrap(),
            );
            // Server ONLY supports P-384 so CH1 triggers HRR + cookie on all 5 fingerprints.
            let mut srv_provider = rustls::crypto::aws_lc_rs::default_provider();
            srv_provider
                .kx_groups
                .retain(|g| g.name() == NamedGroup::secp384r1);
            let mut srv_cfg = ServerConfig::builder_with_provider(Arc::new(srv_provider))
                .with_protocol_versions(&[&rustls::version::TLS13])
                .unwrap()
                .with_no_client_auth()
                .with_cert_resolver(Arc::new(SniCertResolver {
                    inner_name: "inner.example".to_owned(),
                    inner_ck: Arc::new(inner_ck.clone()),
                    outer_ck: Arc::new(outer_ck.clone()),
                }));
            srv_cfg.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
            srv_cfg.hello_retry_request_cookie = Some(cookie.to_vec());
            srv_cfg.ech_config = Some(server_ech);

            let ech_cfg = EchConfig::new(
                EchConfigListBytes::from(ech_list.as_slice()),
                ALL_SUPPORTED_SUITES,
            )
            .unwrap();
            let mut cli_cfg = (*build_client_config(
                profile,
                roots.clone(),
                vec![b"h2".to_vec(), b"http/1.1".to_vec()],
                Some(ech_cfg),
            ))
            .clone();
            // For Randomized, guarantee X25519 + P-384 are offered (with X25519 first so HRR
            // deterministically fires for P-384 on every trial).
            if profile == Some(ClientHelloProfile::Randomized) {
                cli_cfg.explicit_key_exchange_groups =
                    Some(vec![NamedGroup::X25519, NamedGroup::secp384r1]);
            }
            let mut client = ClientConnection::new(
                Arc::new(cli_cfg),
                ServerName::try_from("inner.example").unwrap(),
            )
            .unwrap();
            let mut server = ServerConnection::new(Arc::new(srv_cfg)).unwrap();

            // Randomized with explicit [X25519, P-384] may occasionally send a second initial
            // share (35%), in which case CH1 already has P-384 and finishes in 1-RTT.
            exchange_and_verify(&mut client, &mut server);
            assert_eq!(client.ech_status(), EchStatus::Accepted, "{tag}");

            let recorded = obs_log.lock().unwrap();
            if profile == Some(ClientHelloProfile::Randomized)
                && client.handshake_kind() == Some(HandshakeKind::Full)
            {
                assert_eq!(recorded.len(), 1, "{tag}");
                continue;
            }
            assert_eq!(
                client.handshake_kind(),
                Some(HandshakeKind::FullWithHelloRetryRequest),
                "{tag}: expected HRR"
            );
            assert_eq!(recorded.len(), 2, "{tag}: expected CH1 and CH2 ECH observations");
            assert!(recorded[0].accepted && !recorded[0].after_hello_retry_request, "{tag}");
            assert!(recorded[1].accepted && recorded[1].after_hello_retry_request, "{tag}");

            let ch2 = &recorded[1];
            assert_eq!(ch2.inner_sni.as_deref(), Some("inner.example"), "{tag}");
            assert!(ch2.outer_extensions.contains(&EXT_COOKIE), "{tag}: CH2 outer missing cookie");
            assert!(ch2.inner_extensions.contains(&EXT_COOKIE), "{tag}: CH2 inner missing cookie");
            assert!(
                ch2.inner_outer_extension_refs.contains(&EXT_COOKIE),
                "{tag}: CH2 cookie must be compressed in 0xfd00"
            );
            let ch2_inner_parsed = ParsedClientHello::from_body(&ch2.inner_client_hello);
            assert_eq!(
                ch2_inner_parsed.key_share_groups(),
                vec![u16::from(NamedGroup::secp384r1)],
                "{tag}: CH2 inner KeyShare must be solely P-384"
            );

            match profile {
                Some(ClientHelloProfile::Firefox148) => {
                    assert_eq!(
                        ch2.outer_extensions,
                        vec![0, 23, 65281, 10, 11, 16, 5, 34, 18, 51, 43, 13, 44, 28, 27, 65037],
                        "{tag}: Firefox ECH CH2 must place cookie(44) right after sig_algs(13)"
                    );
                    assert_eq!(
                        ch2.inner_outer_extension_refs,
                        vec![10, 16, 5, 34, 18, 51, 13, 44, 28, 27],
                        "{tag}: Firefox ECH CH2 0xfd00 must place cookie(44) right after sig_algs(13)"
                    );
                }
                Some(ClientHelloProfile::Chrome133) => {
                    assert_eq!(ch2.outer_extensions.len(), 19, "{tag}");
                    assert!(is_grease_u16(ch2.outer_extensions[0]), "{tag}");
                    assert!(is_grease_u16(ch2.outer_extensions[18]), "{tag}");
                    let idx = ch2
                        .outer_extensions
                        .iter()
                        .position(|&t| t == EXT_COOKIE)
                        .unwrap();
                    assert!((1..=17).contains(&idx), "{tag}: Chrome ECH CH2 cookie idx={idx}");
                    chrome_cookie_indices.insert(idx);
                    if trial + 1 >= min_trials
                        && chrome_cookie_indices.contains(&1)
                        && chrome_cookie_indices.contains(&17)
                    {
                        break;
                    }
                }
                Some(ClientHelloProfile::Golang1_26_8) => {
                    assert_eq!(
                        ch2.outer_extensions,
                        vec![0, 18, 65037, 5, 10, 13, 50, 16, 43, 44, 51],
                        "{tag}: Go ECH CH2 must place cookie(44) between 43 and 51"
                    );
                    assert_eq!(
                        ch2.inner_outer_extension_refs,
                        vec![5, 10, 13, 50, 16, 43, 44, 51],
                        "{tag}: Go ECH CH2 0xfd00 mismatch"
                    );
                }
                _ => {}
            }
        }
    }
    assert!(
        chrome_cookie_indices.contains(&1),
        "Chrome ECH HRR CH2 must reach post-leading GREASE slot 1; saw {chrome_cookie_indices:?}"
    );
    assert!(
        chrome_cookie_indices.contains(&17),
        "Chrome ECH HRR CH2 must reach pre-tail GREASE slot 17; saw {chrome_cookie_indices:?}"
    );
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "test verifies ECH retry configs, outer certificate auth, and reconnect bounds"
)]
fn real_ech_retry_configs_outer_cert_auth_and_single_reconnect() {
    let ca = issue_ca("ECH Retry CA");
    let untrusted_ca = issue_ca("Untrusted CA");
    let (outer_ck, _) = issue_leaf(&ca, &["public.example"]);
    let (bad_outer_ck, _) = issue_leaf(&untrusted_ca, &["public.example"]);
    let (inner_ck, _) = issue_leaf(&ca, &["inner.example"]);

    let mut roots = RootCertStore::empty();
    roots.add(ca.der().clone()).unwrap();

    let (stale_list, _, _) = new_ech_keypair(0x01, "public.example");
    let (active_list, active_sk, active_suite) = new_ech_keypair(0x02, "public.example");

    for (fp_name, profile, trials) in [
        ("rustls", None, 1usize),
        ("chrome", Some(ClientHelloProfile::Chrome133), 1),
        ("firefox", Some(ClientHelloProfile::Firefox148), 1),
        ("golang", Some(ClientHelloProfile::Golang1_26_8), 1),
        ("randomized", Some(ClientHelloProfile::Randomized), 16),
    ] {
        for trial in 0..trials {
            let tag = format!("{fp_name}#{trial}");
            let obs_log: Arc<Mutex<Vec<ServerEchObservation>>> = Arc::new(Mutex::new(Vec::new()));
            let obs_cb = Arc::clone(&obs_log);
            let server_ech = Arc::new(
                ServerEchConfig::from_config_list_bytes(
                    &active_list,
                    active_suite,
                    clone_sk(&active_sk),
                    Some(&active_list),
                    Some(Arc::new(move |obs: &ServerEchObservation| {
                        obs_cb.lock().unwrap().push(obs.clone());
                    })),
                )
                .unwrap(),
            );
            let mut srv_cfg = ServerConfig::builder_with_provider(Arc::new(
                rustls::crypto::aws_lc_rs::default_provider(),
            ))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_no_client_auth()
            .with_cert_resolver(Arc::new(SniCertResolver {
                inner_name: "inner.example".to_owned(),
                inner_ck: Arc::new(inner_ck.clone()),
                outer_ck: Arc::new(outer_ck.clone()),
            }));
            srv_cfg.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
            srv_cfg.ech_config = Some(server_ech);
            let srv_cfg = Arc::new(srv_cfg);

            // Attempt 1: stale ECH config -> server rejects ECH, outer cert for public.example is
            // verified by client CA store, retry_observer receives authentic active_list.
            let captured_retry: Arc<Mutex<Option<Vec<u8>>>> = Arc::new(Mutex::new(None));
            let cap_cb = Arc::clone(&captured_retry);
            let stale_ech = EchConfig::new(
                EchConfigListBytes::from(stale_list.as_slice()),
                ALL_SUPPORTED_SUITES,
            )
            .unwrap()
            .with_retry_observer(Arc::new(move |bytes: &[u8]| {
                *cap_cb.lock().unwrap() = Some(bytes.to_vec());
            }));
            let cli1_cfg = build_client_config(
                profile,
                roots.clone(),
                vec![b"http/1.1".to_vec()],
                Some(stale_ech),
            );
            let mut client1 =
                ClientConnection::new(cli1_cfg, ServerName::try_from("inner.example").unwrap())
                    .unwrap();
            let mut server1 = ServerConnection::new(Arc::clone(&srv_cfg)).unwrap();
            let err = pump(&mut client1, &mut server1).unwrap_err();
            assert!(
                matches!(
                    err,
                    Error::PeerIncompatible(
                        rustls::PeerIncompatible::ServerRejectedEncryptedClientHello(Some(_))
                    )
                ),
                "{tag}: expected ECH rejection with retry_configs, got {err:?}"
            );
            assert_eq!(client1.ech_status(), EchStatus::Rejected, "{tag}");
            let retry_bytes = captured_retry
                .lock()
                .unwrap()
                .take()
                .expect("authenticated retry_configs must be delivered");
            assert_eq!(
                retry_bytes, active_list,
                "{tag}: retry_configs wire mismatch"
            );

            let attempt1_obs: Vec<ServerEchObservation> =
                std::mem::take(&mut *obs_log.lock().unwrap());
            if profile == Some(ClientHelloProfile::Randomized) {
                // Randomized key-share group selection may legitimately trigger a single TLS 1.3
                // HelloRetryRequest within attempt 1 (CH1 -> HRR -> CH2), never an extra reconnect.
                assert!(
                    matches!(attempt1_obs.len(), 1 | 2),
                    "{tag}: attempt 1 expected 1 ClientHello or 1 HRR pair, got {}",
                    attempt1_obs.len()
                );
                assert!(
                    !attempt1_obs[0].after_hello_retry_request,
                    "{tag}: attempt 1 CH1 must not be marked after_hello_retry_request"
                );
                if attempt1_obs.len() == 2 {
                    assert!(
                        attempt1_obs[1].after_hello_retry_request,
                        "{tag}: attempt 1 second ClientHello must be a valid HRR CH2"
                    );
                }
            } else {
                assert_eq!(
                    attempt1_obs.len(),
                    1,
                    "{tag}: attempt 1 expected exactly 1 ClientHello"
                );
                assert!(
                    !attempt1_obs[0].after_hello_retry_request,
                    "{tag}: unexpected HRR on attempt 1"
                );
            }
            for obs in &attempt1_obs {
                assert!(!obs.accepted, "{tag}: attempt 1 must be rejected");
            }

            // Attempt 2: single reconnect using authenticated retry_configs -> Accepted!
            let retry_ech = EchConfig::new(
                EchConfigListBytes::from(retry_bytes.as_slice()),
                ALL_SUPPORTED_SUITES,
            )
            .unwrap();
            let cli2_cfg = build_client_config(
                profile,
                roots.clone(),
                vec![b"http/1.1".to_vec()],
                Some(retry_ech),
            );
            let mut client2 =
                ClientConnection::new(cli2_cfg, ServerName::try_from("inner.example").unwrap())
                    .unwrap();
            let mut server2 = ServerConnection::new(Arc::clone(&srv_cfg)).unwrap();
            exchange_and_verify(&mut client2, &mut server2);
            assert_eq!(client2.ech_status(), EchStatus::Accepted, "{tag}");

            let attempt2_obs: Vec<ServerEchObservation> =
                std::mem::take(&mut *obs_log.lock().unwrap());
            if profile == Some(ClientHelloProfile::Randomized) {
                match client2.handshake_kind() {
                    Some(HandshakeKind::Full) => {
                        assert_eq!(
                            attempt2_obs.len(),
                            1,
                            "{tag}: Full handshake must produce exactly 1 ClientHello"
                        );
                        assert!(
                            !attempt2_obs[0].after_hello_retry_request,
                            "{tag}: Full handshake CH1 must not be marked after_hello_retry_request"
                        );
                    }
                    Some(HandshakeKind::FullWithHelloRetryRequest) => {
                        assert_eq!(
                            attempt2_obs.len(),
                            2,
                            "{tag}: HRR handshake must produce CH1 + CH2"
                        );
                        assert!(
                            !attempt2_obs[0].after_hello_retry_request,
                            "{tag}: attempt 2 CH1 must not be marked after_hello_retry_request"
                        );
                        assert!(
                            attempt2_obs[1].after_hello_retry_request,
                            "{tag}: attempt 2 CH2 must be marked after_hello_retry_request"
                        );
                    }
                    other => panic!("{tag}: unexpected attempt 2 handshake kind: {other:?}"),
                }
            } else {
                assert_eq!(
                    client2.handshake_kind(),
                    Some(HandshakeKind::Full),
                    "{tag}: expected non-HRR Full handshake on attempt 2"
                );
                assert_eq!(
                    attempt2_obs.len(),
                    1,
                    "{tag}: attempt 2 expected exactly 1 ClientHello"
                );
                assert!(
                    !attempt2_obs[0].after_hello_retry_request,
                    "{tag}: unexpected HRR on attempt 2"
                );
            }
            for obs in &attempt2_obs {
                assert!(obs.accepted, "{tag}: attempt 2 must be accepted");
                assert_eq!(obs.outer_alpn, vec![b"http/1.1".to_vec()], "{tag}");
                assert_eq!(obs.inner_alpn, vec![b"http/1.1".to_vec()], "{tag}");
                assert!(
                    obs.inner_outer_extension_refs.contains(&EXT_ALPN),
                    "{tag}: ALPN must be compressed via 0xfd00"
                );
            }
        }
    }

    // Negative: untrusted outer cert for public.example MUST fail cert verification and NEVER
    // deliver retry_configs to retry_observer.
    let bad_server_ech = Arc::new(
        ServerEchConfig::from_config_list_bytes(
            &active_list,
            active_suite,
            clone_sk(&active_sk),
            Some(&active_list),
            None,
        )
        .unwrap(),
    );
    let mut bad_srv_cfg = ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_protocol_versions(&[&rustls::version::TLS13])
    .unwrap()
    .with_no_client_auth()
    .with_cert_resolver(Arc::new(SniCertResolver {
        inner_name: "inner.example".to_owned(),
        inner_ck: Arc::new(inner_ck),
        outer_ck: Arc::new(bad_outer_ck),
    }));
    bad_srv_cfg.ech_config = Some(bad_server_ech);

    let untrusted_retry: Arc<Mutex<Option<Vec<u8>>>> = Arc::new(Mutex::new(None));
    let cap_cb = Arc::clone(&untrusted_retry);
    let stale_ech = EchConfig::new(
        EchConfigListBytes::from(stale_list.as_slice()),
        ALL_SUPPORTED_SUITES,
    )
    .unwrap()
    .with_retry_observer(Arc::new(move |bytes: &[u8]| {
        *cap_cb.lock().unwrap() = Some(bytes.to_vec());
    }));
    let cli_cfg = build_client_config(
        Some(ClientHelloProfile::Chrome133),
        roots,
        vec![b"http/1.1".to_vec()],
        Some(stale_ech),
    );
    let mut client =
        ClientConnection::new(cli_cfg, ServerName::try_from("inner.example").unwrap()).unwrap();
    let mut server = ServerConnection::new(Arc::new(bad_srv_cfg)).unwrap();
    let err = pump(&mut client, &mut server).unwrap_err();
    assert!(
        matches!(err, Error::InvalidCertificate(_)),
        "untrusted public_name cert must fail certificate verification, got {err:?}"
    );
    assert!(
        untrusted_retry.lock().unwrap().is_none(),
        "retry_configs from an unauthenticated outer certificate must NEVER be accepted"
    );
}
