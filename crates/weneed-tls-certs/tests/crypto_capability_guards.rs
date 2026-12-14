// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Permanent TLS cryptographic capability and baseline regression guards.
//!
//! These integration tests intentionally act as tripwires across future
//! `vendor/rustls`, `aws-lc-rs`, and `aws-lc-sys` upgrades so that:
//! 1. The pinned `rustls 0.23.46` default client `supported_groups` and initial
//!    `key_share` baseline (`helloRustls_0_23_46` / `"rustls"`) cannot drift
//!    silently on an upstream `rustls` bump without executing the project review
//!    gate recorded in `vendor/rustls/WENEED_PATCH.json`.
//! 2. All nine `aws-lc-rs` key-exchange groups exposed via `keyExchangeGroups`
//!    remain genuinely negotiable end-to-end (TLS 1.3 for all 9; TLS 1.2 for the
//!    4 classical ECDHE curves).
//! 3. Every client fingerprint (`rustls`, `chrome`, `firefox`, `safari`,
//!    `golang`, `randomized`, `randomizedStrongShare`) plus all 16 explicit
//!    `Tls12CipherSuite` entries preserve their exact negotiable cipher-suite
//!    contract -- including legacy CBC, static RSA, and 3DES suites where
//!    required, and strict exclusion on pure-modern profiles.
//! 4. Explicit `keyExchangeGroups` overrides (including pure ML-KEM first)
//!    under `randomized` and `randomizedStrongShare` deterministically honor
//!    user ordering while upholding RFC 8446 Section 4.2.8 and strong-share
//!    invariants.

use std::fmt;
use std::io::{Read, Write};
use std::sync::Arc;

use aws_lc_rs::rand::{SecureRandom as AwsSecureRandom, SystemRandom};
use aws_lc_rs::rsa::{Pkcs1PrivateDecryptingKey, PrivateDecryptingKey};
use rustls::crypto::CryptoProvider;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
use rustls::sign::{CertifiedKey, Signer, SigningKey, Tls12RsaDecrypter};
use rustls::{
    ClientConfig, ClientConnection, Error, HandshakeKind, NamedGroup, ProtocolVersion,
    RootCertStore, ServerConfig, ServerConnection, SignatureAlgorithm, SignatureScheme,
};
use weneed_config_adapter::{
    BrowserFingerprint, StreamSecurityPlan, Tls12CipherSuite, TlsKeyExchangeGroup,
    parse_native_config_json,
};
use weneed_tls_certs::browser_tls;

const TEST_HOST: &str = "guard.example";

const TLS13_SUITES: [u16; 3] = [0x1301, 0x1302, 0x1303];
const TLS12_MODERN_ECDSA_SUITES: [u16; 3] = [0xc02b, 0xc02c, 0xcca9];
const TLS12_MODERN_RSA_SUITES: [u16; 3] = [0xc02f, 0xc030, 0xcca8];
const TLS12_CBC_ECDSA_SUITES: [u16; 2] = [0xc009, 0xc00a];
const TLS12_CBC_RSA_SUITES: [u16; 2] = [0xc013, 0xc014];
const TLS12_STATIC_RSA_SUITES: [u16; 4] = [0x009c, 0x009d, 0x002f, 0x0035];
const TLS12_3DES_SUITES: [u16; 2] = [0xc012, 0x000a];

/// Complete universe of 19 real cipher suites implemented across default,
/// CBC, and legacy TLS 1.2 providers.
const ALL_19_REAL_SUITES: [u16; 19] = [
    0x1301, 0x1302, 0x1303, 0xc02b, 0xc02c, 0xcca9, 0xc02f, 0xc030, 0xcca8, 0xc009, 0xc00a,
    0xc013, 0xc014, 0x009c, 0x009d, 0x002f, 0x0035, 0xc012, 0x000a,
];

/// All 10 non-modern TLS 1.2 suites (4 CBC-SHA1 + 4 static RSA + 2 3DES).
const NON_MODERN_TLS12_SUITES: [Tls12CipherSuite; 10] = [
    Tls12CipherSuite::TlsEcdheEcdsaWithAes128CbcSha,
    Tls12CipherSuite::TlsEcdheRsaWithAes128CbcSha,
    Tls12CipherSuite::TlsEcdheEcdsaWithAes256CbcSha,
    Tls12CipherSuite::TlsEcdheRsaWithAes256CbcSha,
    Tls12CipherSuite::TlsRsaWithAes128GcmSha256,
    Tls12CipherSuite::TlsRsaWithAes256GcmSha384,
    Tls12CipherSuite::TlsRsaWithAes128CbcSha,
    Tls12CipherSuite::TlsRsaWithAes256CbcSha,
    Tls12CipherSuite::TlsEcdheRsaWith3desEdeCbcSha,
    Tls12CipherSuite::TlsRsaWith3desEdeCbcSha,
];

struct TestIdentity {
    cert_der: CertificateDer<'static>,
    key_der: Vec<u8>,
    roots: Arc<RootCertStore>,
}

fn generate_rsa_identity() -> TestIdentity {
    let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_RSA_SHA256).expect("generate RSA key");
    let mut params =
        rcgen::CertificateParams::new(vec![TEST_HOST.to_owned()]).expect("RSA cert params");
    params.key_usages = vec![
        rcgen::KeyUsagePurpose::DigitalSignature,
        rcgen::KeyUsagePurpose::KeyEncipherment,
    ];
    params.extended_key_usages = vec![rcgen::ExtendedKeyUsagePurpose::ServerAuth];
    let cert = params.self_signed(&key).expect("self-sign RSA cert");
    let cert_der = cert.der().clone();
    let mut roots = RootCertStore::empty();
    roots.add(cert_der.clone()).expect("add RSA root");
    TestIdentity {
        cert_der,
        key_der: key.serialize_der(),
        roots: Arc::new(roots),
    }
}

fn generate_ecdsa_identity() -> TestIdentity {
    let key =
        rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).expect("generate ECDSA key");
    let mut params =
        rcgen::CertificateParams::new(vec![TEST_HOST.to_owned()]).expect("ECDSA cert params");
    params.key_usages = vec![rcgen::KeyUsagePurpose::DigitalSignature];
    params.extended_key_usages = vec![rcgen::ExtendedKeyUsagePurpose::ServerAuth];
    let cert = params.self_signed(&key).expect("self-sign ECDSA cert");
    let cert_der = cert.der().clone();
    let mut roots = RootCertStore::empty();
    roots.add(cert_der.clone()).expect("add ECDSA root");
    TestIdentity {
        cert_der,
        key_der: key.serialize_der(),
        roots: Arc::new(roots),
    }
}

/// Test-only TLS 1.2 static-RSA premaster decrypter so live in-memory client
/// handshakes can verify all five static-RSA cipher suites (including 3DES
/// `0x000a`) end-to-end. Production servers intentionally never expose this.
struct TestTls12RsaDecrypter {
    key: Pkcs1PrivateDecryptingKey,
}

impl fmt::Debug for TestTls12RsaDecrypter {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("TestTls12RsaDecrypter")
    }
}

impl Tls12RsaDecrypter for TestTls12RsaDecrypter {
    fn decrypt_tls12_premaster(
        &self,
        ciphertext: &[u8],
        client_version: ProtocolVersion,
        output: &mut [u8; 48],
    ) {
        let mut fallback = [0u8; 48];
        SystemRandom::new()
            .fill(&mut fallback)
            .expect("fill fallback premaster");
        let mut plaintext = vec![0u8; self.key.min_output_size()];
        let expected_version = u16::from(client_version).to_be_bytes();
        if let Ok(decrypted) = self.key.decrypt(ciphertext, &mut plaintext)
            && decrypted.len() == 48
            && decrypted[..2] == expected_version
        {
            output.copy_from_slice(decrypted);
        } else {
            output.copy_from_slice(&fallback);
        }
    }
}

struct TestStaticRsaSigningKey {
    inner: Arc<dyn SigningKey>,
    decrypter: Arc<dyn Tls12RsaDecrypter>,
}

impl fmt::Debug for TestStaticRsaSigningKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("TestStaticRsaSigningKey")
    }
}

impl SigningKey for TestStaticRsaSigningKey {
    fn choose_scheme(&self, offered: &[SignatureScheme]) -> Option<Box<dyn Signer>> {
        self.inner.choose_scheme(offered)
    }

    fn algorithm(&self) -> SignatureAlgorithm {
        self.inner.algorithm()
    }

    fn tls12_rsa_decrypter(&self) -> Option<Arc<dyn Tls12RsaDecrypter>> {
        Some(Arc::clone(&self.decrypter))
    }
}

fn static_rsa_certified_key(provider: &CryptoProvider, identity: &TestIdentity) -> Arc<CertifiedKey> {
    let inner = provider
        .key_provider
        .load_private_key(PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
            identity.key_der.clone(),
        )))
        .expect("load RSA signing key");
    let raw_key = PrivateDecryptingKey::from_pkcs8(&identity.key_der).expect("parse RSA PKCS8");
    let pkcs1 = Pkcs1PrivateDecryptingKey::new(raw_key).expect("construct PKCS1 decrypter");
    let signing_key: Arc<dyn SigningKey> = Arc::new(TestStaticRsaSigningKey {
        inner,
        decrypter: Arc::new(TestTls12RsaDecrypter { key: pkcs1 }),
    });
    Arc::new(CertifiedKey::new(vec![identity.cert_der.clone()], signing_key))
}

#[derive(Debug)]
struct FixedCertResolver(Arc<CertifiedKey>);

impl rustls::server::ResolvesServerCert for FixedCertResolver {
    fn resolve(&self, _client_hello: rustls::server::ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        Some(Arc::clone(&self.0))
    }
}

fn is_grease_u16(value: u16) -> bool {
    (value & 0x0f0f) == 0x0a0a && (value >> 8) == (value & 0xff)
}

struct ParsedClientHello {
    cipher_suites: Vec<u16>,
    supported_groups: Vec<u16>,
    key_share_groups: Vec<u16>,
}

fn parse_client_hello_wire(record: &[u8]) -> ParsedClientHello {
    assert!(
        record.len() >= 9 && record[0] == 22 && record[5] == 1,
        "expected TLS handshake ClientHello record"
    );
    let hs_len =
        (usize::from(record[6]) << 16) | (usize::from(record[7]) << 8) | usize::from(record[8]);
    let body = &record[9..9 + hs_len];
    let mut pos = 2 + 32; // legacy_version + random
    let sid_len = usize::from(body[pos]);
    pos += 1 + sid_len;
    let cs_len = usize::from(u16::from_be_bytes([body[pos], body[pos + 1]]));
    pos += 2;
    let cipher_suites = body[pos..pos + cs_len]
        .as_chunks::<2>()
        .0
        .iter()
        .copied()
        .map(u16::from_be_bytes)
        .collect();
    pos += cs_len;
    let comp_len = usize::from(body[pos]);
    pos += 1 + comp_len;
    let ext_len = usize::from(u16::from_be_bytes([body[pos], body[pos + 1]]));
    pos += 2;
    let ext_end = pos + ext_len;

    let mut supported_groups = Vec::new();
    let mut key_share_groups = Vec::new();
    while pos < ext_end {
        let ext_ty = u16::from_be_bytes([body[pos], body[pos + 1]]);
        let len = usize::from(u16::from_be_bytes([body[pos + 2], body[pos + 3]]));
        pos += 4;
        let payload = &body[pos..pos + len];
        pos += len;
        if ext_ty == 10 && payload.len() >= 2 {
            let list_len = usize::from(u16::from_be_bytes([payload[0], payload[1]]));
            supported_groups = payload[2..2 + list_len]
                .as_chunks::<2>()
                .0
                .iter()
                .copied()
                .map(u16::from_be_bytes)
                .collect();
        } else if ext_ty == 51 && payload.len() >= 2 {
            let list_len = usize::from(u16::from_be_bytes([payload[0], payload[1]]));
            let mut ks_pos = 2;
            let ks_end = 2 + list_len;
            while ks_pos < ks_end {
                let group = u16::from_be_bytes([payload[ks_pos], payload[ks_pos + 1]]);
                let key_len = usize::from(u16::from_be_bytes([
                    payload[ks_pos + 2],
                    payload[ks_pos + 3],
                ]));
                key_share_groups.push(group);
                ks_pos += 4 + key_len;
            }
        }
    }
    ParsedClientHello {
        cipher_suites,
        supported_groups,
        key_share_groups,
    }
}

fn capture_client_hello(config: Arc<ClientConfig>) -> ParsedClientHello {
    let mut conn = ClientConnection::new(
        config,
        ServerName::try_from(TEST_HOST).expect("valid server name"),
    )
    .expect("construct client connection");
    let mut wire = Vec::new();
    while conn.wants_write() {
        conn.write_tls(&mut wire).expect("write ClientHello");
    }
    parse_client_hello_wire(&wire)
}

fn try_drive_handshake(
    client: &mut ClientConnection,
    server: &mut ServerConnection,
) -> Result<(), Error> {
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
                server.process_new_packets()?;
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
                client.process_new_packets()?;
            }
        }
        if !client.is_handshaking() && !server.is_handshaking() {
            return Ok(());
        }
    }
    Err(Error::General(
        "in-memory TLS handshake did not converge within 32 flights".into(),
    ))
}

fn exchange_app_echo(
    client: &mut ClientConnection,
    server: &mut ServerConnection,
    c2s_msg: &[u8],
    s2c_msg: &[u8],
) {
    client.writer().write_all(c2s_msg).expect("client write app");
    let mut wire = Vec::new();
    while client.wants_write() {
        client.write_tls(&mut wire).expect("client flush app");
    }
    let mut slice = wire.as_slice();
    while !slice.is_empty() {
        server.read_tls(&mut slice).expect("server read app");
        server.process_new_packets().expect("server process app");
    }
    let mut received = vec![0u8; c2s_msg.len()];
    server
        .reader()
        .read_exact(&mut received)
        .expect("server read plaintext");
    assert_eq!(received.as_slice(), c2s_msg);

    server.writer().write_all(s2c_msg).expect("server write app");
    wire.clear();
    while server.wants_write() {
        server.write_tls(&mut wire).expect("server flush app");
    }
    let mut slice = wire.as_slice();
    while !slice.is_empty() {
        client.read_tls(&mut slice).expect("client read app");
        client.process_new_packets().expect("client process app");
    }
    let mut echoed = vec![0u8; s2c_msg.len()];
    client
        .reader()
        .read_exact(&mut echoed)
        .expect("client read plaintext");
    assert_eq!(echoed.as_slice(), s2c_msg);
}

fn is_ordered_subsequence(sub: &[u16], sup: &[u16]) -> bool {
    let mut cursor = 0;
    for &item in sub {
        let Some(offset) = sup[cursor..].iter().position(|&candidate| candidate == item) else {
            return false;
        };
        cursor += offset + 1;
    }
    true
}

fn suite_requires_ecdsa(suite: u16) -> bool {
    TLS12_MODERN_ECDSA_SUITES.contains(&suite) || TLS12_CBC_ECDSA_SUITES.contains(&suite)
}

fn suite_requires_static_rsa(suite: u16) -> bool {
    TLS12_STATIC_RSA_SUITES.contains(&suite) || suite == 0x000a
}

fn build_single_suite_server(
    suite: u16,
    rsa_identity: &TestIdentity,
    ecdsa_identity: &TestIdentity,
) -> (Arc<ServerConfig>, Arc<RootCertStore>) {
    let mut provider = rustls::crypto::aws_lc_rs::tls12_legacy_compatibility_provider()
        .expect("legacy compat provider");
    provider.kx_groups = rustls::crypto::aws_lc_rs::randomized_provider().kx_groups;
    provider
        .cipher_suites
        .retain(|cs| u16::from(cs.suite()) == suite);
    assert_eq!(
        provider.cipher_suites.len(),
        1,
        "cipher suite 0x{suite:04x} missing from aws-lc-rs compatibility provider"
    );

    let is_tls13 = TLS13_SUITES.contains(&suite);
    let versions: &[&rustls::SupportedProtocolVersion] = if is_tls13 {
        &[&rustls::version::TLS13]
    } else {
        &[&rustls::version::TLS12]
    };

    let (identity, server_cfg) = if suite_requires_ecdsa(suite) {
        let cfg = ServerConfig::builder_with_provider(Arc::new(provider))
            .with_protocol_versions(versions)
            .expect("server versions")
            .with_no_client_auth()
            .with_single_cert(
                vec![ecdsa_identity.cert_der.clone()],
                PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(ecdsa_identity.key_der.clone())),
            )
            .expect("ECDSA server config");
        (ecdsa_identity, cfg)
    } else if suite_requires_static_rsa(suite) {
        let cert_key = static_rsa_certified_key(&provider, rsa_identity);
        let cfg = ServerConfig::builder_with_provider(Arc::new(provider))
            .with_protocol_versions(versions)
            .expect("server versions")
            .with_no_client_auth()
            .with_cert_resolver(Arc::new(FixedCertResolver(cert_key)));
        (rsa_identity, cfg)
    } else {
        let cfg = ServerConfig::builder_with_provider(Arc::new(provider))
            .with_protocol_versions(versions)
            .expect("server versions")
            .with_no_client_auth()
            .with_single_cert(
                vec![rsa_identity.cert_der.clone()],
                PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(rsa_identity.key_der.clone())),
            )
            .expect("RSA server config");
        (rsa_identity, cfg)
    };

    (Arc::new(server_cfg), Arc::clone(&identity.roots))
}

fn build_client_for_fingerprint(
    fingerprint: Option<BrowserFingerprint>,
    roots: Arc<RootCertStore>,
    disable_pq: bool,
    kx_groups: Option<&[TlsKeyExchangeGroup]>,
    tls12_suites: Option<&[Tls12CipherSuite]>,
) -> Arc<ClientConfig> {
    let base = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let prov = browser_tls::provider_with_overrides(
        &base,
        fingerprint,
        disable_pq,
        kx_groups,
        tls12_suites,
    )
    .expect("build fingerprint provider");
    let cfg = ClientConfig::builder_with_provider(prov)
        .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])
        .expect("client protocol versions")
        .with_root_certificates(roots)
        .with_no_client_auth();
    let cfg = browser_tls::apply(cfg, fingerprint, false);
    Arc::new(browser_tls::apply_client_overrides(
        cfg,
        disable_pq,
        kx_groups,
        tls12_suites,
    ))
}

/// UPGRADE GUARD -- Pinned `rustls 0.23.46` `ClientHello` baseline (`"rustls"` /
/// `"helloRustls_0_23_46"`).
///
/// Project resolution: default non-fingerprint client `supported_groups` and
/// initial TLS 1.3 `key_share` intentionally stay on the vendored
/// `rustls 0.23.46` baseline (`[X25519MLKEM768, X25519, secp256r1, secp384r1]`
/// with initial key shares `[X25519MLKEM768, X25519]`) to avoid inducing extra
/// `HelloRetryRequests` against legacy non-PQ servers, while non-REALITY server
/// defaults stay decoupled on the 9-group descending list.
///
/// IF THIS TEST FAILS AFTER UPGRADING `vendor/rustls` (e.g. `>= 0.23.48 /
/// 0.23.49`, where upstream changes `DEFAULT_KX_GROUPS` order or key-share
/// selection to prioritize P-384 / `PostQuantumAndClassical`), DO NOT blindly
/// rewrite these expectations! Follow the upgrade gate in
/// `vendor/rustls/WENEED_PATCH.json` first and make an explicit decision on
/// whether to preserve the `0.23.46` baseline or version-bump
/// `helloRustls_0_23_46`.
#[test]
fn default_rustls_0_23_46_client_hello_groups_and_key_shares_pinned() {
    let default_names: Vec<NamedGroup> = rustls::crypto::aws_lc_rs::DEFAULT_KX_GROUPS
        .iter()
        .map(|g| g.name())
        .collect();
    assert_eq!(
        default_names,
        vec![
            NamedGroup::X25519MLKEM768,
            NamedGroup::X25519,
            NamedGroup::secp256r1,
            NamedGroup::secp384r1,
        ],
        "DEFAULT_KX_GROUPS drifted from pinned rustls 0.23.46 client baseline; review vendor/rustls/WENEED_PATCH.json before changing"
    );

    // Default PQ-enabled ClientHello wire bytes for unfingerprinted rustls.
    let cfg_default =
        build_client_for_fingerprint(None, Arc::new(RootCertStore::empty()), false, None, None);
    let ch_default = capture_client_hello(cfg_default);
    assert_eq!(
        ch_default.supported_groups,
        vec![0x11ec, 0x001d, 0x0017, 0x0018],
        "unfingerprinted rustls ClientHello supported_groups drifted from pinned 0.23.46 baseline"
    );
    assert_eq!(
        ch_default.key_share_groups,
        vec![0x11ec, 0x001d],
        "unfingerprinted rustls ClientHello initial key_share drifted from pinned 0.23.46 [X25519MLKEM768, X25519] baseline"
    );

    // PQ-disabled ClientHello wire bytes for unfingerprinted rustls.
    let cfg_no_pq =
        build_client_for_fingerprint(None, Arc::new(RootCertStore::empty()), true, None, None);
    let ch_no_pq = capture_client_hello(cfg_no_pq);
    assert_eq!(
        ch_no_pq.supported_groups,
        vec![0x001d, 0x0017, 0x0018],
        "disablePqKeyExchange=true supported_groups drifted from [X25519, secp256r1, secp384r1]"
    );
    assert_eq!(
        ch_no_pq.key_share_groups,
        vec![0x001d],
        "disablePqKeyExchange=true initial key_share drifted from [X25519]"
    );

    // Verify native JSON `"rustls"` and `"helloRustls_0_23_46"` both resolve to None.
    for token in ["rustls", "helloRustls_0_23_46"] {
        let doc = serde_json::json!({
            "general": {"schema": {"major": 1, "minor": 0}},
            "inbound": [{
                "tag": "socks-in",
                "protocol": "socks",
                "listen": {"address": "127.0.0.1", "port": 10808}
            }],
            "outbound": [{
                "tag": "tls-out",
                "protocol": "vless",
                "server": {"address": TEST_HOST, "port": 443},
                "security": {"type": "tls", "settings": {"fingerprint": token}},
                "settings": {"uuid": "11111111-2222-3333-4444-555555555555"}
            }],
            "route": {"final": "tls-out"}
        });
        let parsed = parse_native_config_json(&doc.to_string()).expect("parse native rustls fp");
        let StreamSecurityPlan::Tls(tls) =
            parsed.outbounds()[0].stream().expect("stream").security()
        else {
            panic!("expected TLS outbound");
        };
        assert_eq!(
            tls.fingerprint(),
            None,
            "native JSON fingerprint {token:?} must stay bound to unfingerprinted rustls baseline"
        );
    }
}

fn run_single_group_handshake(
    base_provider: &Arc<CryptoProvider>,
    ecdsa_id: &TestIdentity,
    canonical: &str,
    group: TlsKeyExchangeGroup,
    expected_named: NamedGroup,
    version: &'static rustls::SupportedProtocolVersion,
) {
    let kx_impl = browser_tls::aws_kx_group_for_name(expected_named)
        .expect("aws_kx_group_for_name must resolve every supported TlsKeyExchangeGroup");
    assert_eq!(kx_impl.name(), expected_named);

    let mut srv_prov = rustls::crypto::aws_lc_rs::default_provider();
    srv_prov.kx_groups = vec![kx_impl];
    let srv_cfg = Arc::new(
        ServerConfig::builder_with_provider(Arc::new(srv_prov))
            .with_protocol_versions(&[version])
            .expect("server protocol version")
            .with_no_client_auth()
            .with_single_cert(
                vec![ecdsa_id.cert_der.clone()],
                PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(ecdsa_id.key_der.clone())),
            )
            .expect("server cert"),
    );

    let cli_prov =
        browser_tls::provider_with_overrides(base_provider, None, false, Some(&[group]), None)
            .expect("single-group client provider");
    let cli_cfg = Arc::new(
        ClientConfig::builder_with_provider(cli_prov)
            .with_protocol_versions(&[version])
            .expect("client protocol version")
            .with_root_certificates(Arc::clone(&ecdsa_id.roots))
            .with_no_client_auth(),
    );

    let mut client = ClientConnection::new(
        cli_cfg,
        ServerName::try_from(TEST_HOST).expect("server name"),
    )
    .expect("client conn");
    let mut server = ServerConnection::new(srv_cfg).expect("server conn");
    try_drive_handshake(&mut client, &mut server).unwrap_or_else(|err| {
        panic!(
            "{:?} handshake failed for {canonical}: {err}",
            version.version
        )
    });

    assert_eq!(client.protocol_version(), Some(version.version));
    assert_eq!(
        server
            .negotiated_key_exchange_group()
            .expect("server kx group")
            .name(),
        expected_named
    );
    if version.version == ProtocolVersion::TLSv1_3 {
        assert_eq!(
            client
                .negotiated_key_exchange_group()
                .expect("client kx group")
                .name(),
            expected_named
        );
        assert_eq!(client.handshake_kind(), Some(HandshakeKind::Full));
    }
    exchange_app_echo(&mut client, &mut server, b"kx-ping", b"kx-pong");
}

const ALL_NINE_KX_GROUPS: [(&str, &str, TlsKeyExchangeGroup, NamedGroup, bool); 9] = [
    (
        "SecP384r1MLKEM1024",
        "secp384r1MLKEM1024",
        TlsKeyExchangeGroup::SecP384r1MLKEM1024,
        NamedGroup::secp384r1MLKEM1024,
        false,
    ),
    (
        "X25519MLKEM768",
        "X25519MLKEM768",
        TlsKeyExchangeGroup::X25519MLKEM768,
        NamedGroup::X25519MLKEM768,
        false,
    ),
    (
        "SecP256r1MLKEM768",
        "secp256r1MLKEM768",
        TlsKeyExchangeGroup::SecP256r1MLKEM768,
        NamedGroup::secp256r1MLKEM768,
        false,
    ),
    (
        "MLKEM1024",
        "MLKEM1024",
        TlsKeyExchangeGroup::Mlkem1024,
        NamedGroup::MLKEM1024,
        false,
    ),
    (
        "MLKEM768",
        "MLKEM768",
        TlsKeyExchangeGroup::Mlkem768,
        NamedGroup::MLKEM768,
        false,
    ),
    (
        "P521",
        "secp521r1",
        TlsKeyExchangeGroup::P521,
        NamedGroup::secp521r1,
        true,
    ),
    (
        "P384",
        "secp384r1",
        TlsKeyExchangeGroup::P384,
        NamedGroup::secp384r1,
        true,
    ),
    (
        "X25519",
        "X25519",
        TlsKeyExchangeGroup::X25519,
        NamedGroup::X25519,
        true,
    ),
    (
        "P256",
        "secp256r1",
        TlsKeyExchangeGroup::P256,
        NamedGroup::secp256r1,
        true,
    ),
];

/// UPGRADE GUARD -- All nine `aws-lc-rs` key-exchange groups supported by
/// Weneed Core (`keyExchangeGroups`, server defaults, and `randomized*` pool).
///
/// Ensures future `aws-lc-rs`, `aws-lc-sys`, or `vendor/rustls` updates never
/// accidentally drop or break live handshakes for any of the 9 advertised
/// groups (3 hybrid PQ + 2 pure ML-KEM + 4 classical ECDHE).
#[test]
fn aws_lc_rs_all_nine_key_exchange_groups_negotiate_end_to_end() {
    let randomized_names: Vec<NamedGroup> = rustls::crypto::aws_lc_rs::randomized_provider()
        .kx_groups
        .iter()
        .map(|g| g.name())
        .collect();
    assert_eq!(
        randomized_names.len(),
        9,
        "randomized_provider() must retain all 9 modern key-exchange groups"
    );

    let ecdsa_id = generate_ecdsa_identity();
    let base_provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());

    for (canonical, alias, group, expected_named, supports_tls12) in ALL_NINE_KX_GROUPS {
        assert_eq!(TlsKeyExchangeGroup::parse(canonical), Some(group));
        assert_eq!(TlsKeyExchangeGroup::parse(alias), Some(group));
        assert_eq!(NamedGroup::from(group.wire_code()), expected_named);
        assert!(
            randomized_names.contains(&expected_named),
            "randomized_provider() dropped {canonical}"
        );

        run_single_group_handshake(
            &base_provider,
            &ecdsa_id,
            canonical,
            group,
            expected_named,
            &rustls::version::TLS13,
        );
        if supports_tls12 {
            run_single_group_handshake(
                &base_provider,
                &ecdsa_id,
                canonical,
                group,
                expected_named,
                &rustls::version::TLS12,
            );
        }
    }
}

/// UPGRADE GUARD -- Per-fingerprint negotiable cipher-suite contract (TLS 1.3
/// AEAD, TLS 1.2 modern ECDHE AEAD, CBC-SHA1, static RSA, and 3DES) plus all
/// 16 explicit `Tls12CipherSuite` overrides.
///
/// Ensures future `vendor/rustls`, `aws-lc-rs`, or `browser_tls` changes never
/// silently strip required legacy compatibility suites from frozen templates
/// (such as Safari's 3DES suites `0xc012` / `0x000a` or Chrome/Firefox static
/// RSA / CBC suites), nor accidentally expose legacy suites on pure-modern
/// profiles (`rustls` default, `randomized`, `randomizedStrongShare`).
#[test]
#[allow(
    clippy::too_many_lines,
    reason = "verifies the complete positive and negative live cipher-suite negotiation matrix across every fingerprint profile and all 16 explicit TLS 1.2 overrides"
)]
fn all_fingerprints_negotiable_cipher_suites_contract_and_legacy_3des_guard() {
    let rsa_id = generate_rsa_identity();
    let ecdsa_id = generate_ecdsa_identity();

    let mut modern_9 = Vec::new();
    modern_9.extend_from_slice(&TLS13_SUITES);
    modern_9.extend_from_slice(&TLS12_MODERN_ECDSA_SUITES);
    modern_9.extend_from_slice(&TLS12_MODERN_RSA_SUITES);

    let mut chrome_15 = modern_9.clone();
    chrome_15.extend_from_slice(&TLS12_CBC_RSA_SUITES);
    chrome_15.extend_from_slice(&TLS12_STATIC_RSA_SUITES);

    let mut firefox_17 = modern_9.clone();
    firefox_17.extend_from_slice(&TLS12_CBC_ECDSA_SUITES);
    firefox_17.extend_from_slice(&TLS12_CBC_RSA_SUITES);
    firefox_17.extend_from_slice(&TLS12_STATIC_RSA_SUITES);

    let mut safari_19 = firefox_17.clone();
    safari_19.extend_from_slice(&TLS12_3DES_SUITES);

    let mut golang_13 = modern_9.clone();
    golang_13.extend_from_slice(&TLS12_CBC_ECDSA_SUITES);
    golang_13.extend_from_slice(&TLS12_CBC_RSA_SUITES);

    let deterministic_matrix: [(&str, Option<BrowserFingerprint>, &[u16]); 5] = [
        ("rustls", None, &modern_9),
        (
            "chrome133",
            Some(BrowserFingerprint::Chrome133),
            &chrome_15,
        ),
        (
            "firefox148",
            Some(BrowserFingerprint::Firefox148),
            &firefox_17,
        ),
        (
            "safari26_3",
            Some(BrowserFingerprint::Safari26_3),
            &safari_19,
        ),
        (
            "golang1_26_8",
            Some(BrowserFingerprint::Golang1_26_8),
            &golang_13,
        ),
    ];

    for (label, fingerprint, expected_suites) in deterministic_matrix {
        for &suite in &ALL_19_REAL_SUITES {
            let (server_cfg, roots) = build_single_suite_server(suite, &rsa_id, &ecdsa_id);
            let client_cfg = build_client_for_fingerprint(fingerprint, roots, false, None, None);
            let mut client = ClientConnection::new(
                client_cfg,
                ServerName::try_from(TEST_HOST).expect("server name"),
            )
            .expect("client conn");
            let mut server = ServerConnection::new(server_cfg).expect("server conn");
            let outcome = try_drive_handshake(&mut client, &mut server);

            if expected_suites.contains(&suite) {
                outcome.unwrap_or_else(|err| {
                    panic!(
                        "profile {label} must negotiate cipher suite 0x{suite:04x}, got error: {err}"
                    )
                });
                let cli_suite =
                    u16::from(client.negotiated_cipher_suite().expect("cli suite").suite());
                let srv_suite =
                    u16::from(server.negotiated_cipher_suite().expect("srv suite").suite());
                assert_eq!((cli_suite, srv_suite), (suite, suite));
                exchange_app_echo(&mut client, &mut server, b"cs-ping", b"cs-pong");
            } else {
                assert!(
                    outcome.is_err(),
                    "profile {label} unexpectedly negotiated disallowed cipher suite 0x{suite:04x}"
                );
            }
        }
    }

    // Safari 26.3 wire fidelity vs. real backend guard: 0xc008 (ECDSA 3DES)
    // stays advertised on the wire while remaining intentionally unimplemented.
    let safari_cfg = build_client_for_fingerprint(
        Some(BrowserFingerprint::Safari26_3),
        Arc::new(RootCertStore::empty()),
        false,
        None,
        None,
    );
    let safari_ch = capture_client_hello(safari_cfg);
    assert!(
        safari_ch.cipher_suites.contains(&0xc008),
        "Safari 26.3 wire ClientHello should still advertise 0xc008 for wire fidelity"
    );
    assert!(
        safari_ch.cipher_suites.contains(&0xc012) && safari_ch.cipher_suites.contains(&0x000a),
        "Safari 26.3 wire ClientHello must keep both negotiable 3DES suites (0xc012, 0x000a)"
    );

    // Randomized & RandomizedStrongShare: strictly pure-modern 9 AEAD suites.
    let base_provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let modern_tls12_enum = [
        Tls12CipherSuite::TlsEcdheEcdsaWithAes128GcmSha256,
        Tls12CipherSuite::TlsEcdheEcdsaWithAes256GcmSha384,
        Tls12CipherSuite::TlsEcdheEcdsaWithChacha20Poly1305Sha256,
        Tls12CipherSuite::TlsEcdheRsaWithAes128GcmSha256,
        Tls12CipherSuite::TlsEcdheRsaWithAes256GcmSha384,
        Tls12CipherSuite::TlsEcdheRsaWithChacha20Poly1305Sha256,
    ];
    for fp in [
        BrowserFingerprint::Randomized,
        BrowserFingerprint::RandomizedStrongShare,
    ] {
        let prov = browser_tls::provider(Arc::clone(&base_provider), Some(fp))
            .expect("randomized provider");
        let mounted: Vec<u16> = prov
            .cipher_suites
            .iter()
            .map(|cs| u16::from(cs.suite()))
            .collect();
        assert_eq!(
            mounted.len(),
            9,
            "{fp:?} provider must mount strictly the 9 modern AEAD cipher suites"
        );
        for &suite in &mounted {
            assert!(
                modern_9.contains(&suite),
                "{fp:?} mounted unexpected non-modern suite 0x{suite:04x}"
            );
        }

        // All 3 TLS 1.3 suites negotiate deterministically on default randomized profiles.
        for &suite in &TLS13_SUITES {
            let (server_cfg, roots) = build_single_suite_server(suite, &rsa_id, &ecdsa_id);
            let client_cfg = build_client_for_fingerprint(Some(fp), roots, false, None, None);
            let mut client = ClientConnection::new(
                client_cfg,
                ServerName::try_from(TEST_HOST).expect("server name"),
            )
            .expect("client conn");
            let mut server = ServerConnection::new(server_cfg).expect("server conn");
            try_drive_handshake(&mut client, &mut server).unwrap_or_else(|err| {
                panic!("{fp:?} failed to negotiate TLS 1.3 suite 0x{suite:04x}: {err}")
            });
            assert_eq!(
                u16::from(client.negotiated_cipher_suite().expect("suite").suite()),
                suite
            );
            exchange_app_echo(&mut client, &mut server, b"rand13-ping", b"rand13-pong");
        }

        // All 6 modern TLS 1.2 ECDHE AEAD suites negotiate deterministically under explicit override.
        for suite_enum in modern_tls12_enum {
            let suite = suite_enum.wire_code();
            let (server_cfg, roots) = build_single_suite_server(suite, &rsa_id, &ecdsa_id);
            let client_cfg = build_client_for_fingerprint(
                Some(fp),
                roots,
                false,
                None,
                Some(&[suite_enum]),
            );
            let mut client = ClientConnection::new(
                client_cfg,
                ServerName::try_from(TEST_HOST).expect("server name"),
            )
            .expect("client conn");
            let mut server = ServerConnection::new(server_cfg).expect("server conn");
            try_drive_handshake(&mut client, &mut server).unwrap_or_else(|err| {
                panic!("{fp:?} failed to negotiate modern TLS 1.2 suite 0x{suite:04x}: {err}")
            });
            assert_eq!(
                u16::from(client.negotiated_cipher_suite().expect("suite").suite()),
                suite
            );
            exchange_app_echo(&mut client, &mut server, b"rand12-ping", b"rand12-pong");
        }

        // All 10 non-modern suites (CBC, static RSA, 3DES) MUST fail closed both
        // at override construction and on live handshakes.
        for forbidden in NON_MODERN_TLS12_SUITES {
            assert!(
                browser_tls::provider_with_overrides(
                    &base_provider,
                    Some(fp),
                    false,
                    None,
                    Some(&[forbidden]),
                )
                .is_err(),
                "{fp:?} must reject non-modern TLS 1.2 override {forbidden:?}"
            );
            let code = forbidden.wire_code();
            let (server_cfg, roots) = build_single_suite_server(code, &rsa_id, &ecdsa_id);
            let client_cfg = build_client_for_fingerprint(Some(fp), roots, false, None, None);
            let mut client = ClientConnection::new(
                client_cfg,
                ServerName::try_from(TEST_HOST).expect("server name"),
            )
            .expect("client conn");
            let mut server = ServerConnection::new(server_cfg).expect("server conn");
            assert!(
                try_drive_handshake(&mut client, &mut server).is_err(),
                "{fp:?} unexpectedly negotiated forbidden legacy suite 0x{code:04x}"
            );
        }
    }

    // All 16 native JSON `Tls12CipherSuite` entries (6 modern + 4 CBC + 4 static RSA + 2 3DES)
    // must remain parseable and genuinely negotiable via explicit `cipherSuites` override.
    let all_16_iana = [
        (
            "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256",
            Tls12CipherSuite::TlsEcdheEcdsaWithAes128GcmSha256,
        ),
        (
            "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384",
            Tls12CipherSuite::TlsEcdheEcdsaWithAes256GcmSha384,
        ),
        (
            "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256",
            Tls12CipherSuite::TlsEcdheEcdsaWithChacha20Poly1305Sha256,
        ),
        (
            "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256",
            Tls12CipherSuite::TlsEcdheRsaWithAes128GcmSha256,
        ),
        (
            "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384",
            Tls12CipherSuite::TlsEcdheRsaWithAes256GcmSha384,
        ),
        (
            "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256",
            Tls12CipherSuite::TlsEcdheRsaWithChacha20Poly1305Sha256,
        ),
        (
            "TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA",
            Tls12CipherSuite::TlsEcdheEcdsaWithAes128CbcSha,
        ),
        (
            "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA",
            Tls12CipherSuite::TlsEcdheRsaWithAes128CbcSha,
        ),
        (
            "TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA",
            Tls12CipherSuite::TlsEcdheEcdsaWithAes256CbcSha,
        ),
        (
            "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA",
            Tls12CipherSuite::TlsEcdheRsaWithAes256CbcSha,
        ),
        (
            "TLS_RSA_WITH_AES_128_GCM_SHA256",
            Tls12CipherSuite::TlsRsaWithAes128GcmSha256,
        ),
        (
            "TLS_RSA_WITH_AES_256_GCM_SHA384",
            Tls12CipherSuite::TlsRsaWithAes256GcmSha384,
        ),
        (
            "TLS_RSA_WITH_AES_128_CBC_SHA",
            Tls12CipherSuite::TlsRsaWithAes128CbcSha,
        ),
        (
            "TLS_RSA_WITH_AES_256_CBC_SHA",
            Tls12CipherSuite::TlsRsaWithAes256CbcSha,
        ),
        (
            "TLS_ECDHE_RSA_WITH_3DES_EDE_CBC_SHA",
            Tls12CipherSuite::TlsEcdheRsaWith3desEdeCbcSha,
        ),
        (
            "TLS_RSA_WITH_3DES_EDE_CBC_SHA",
            Tls12CipherSuite::TlsRsaWith3desEdeCbcSha,
        ),
    ];
    for (iana_name, suite_enum) in all_16_iana {
        assert_eq!(Tls12CipherSuite::parse_iana(iana_name), Some(suite_enum));
        let code = suite_enum.wire_code();
        let (server_cfg, roots) = build_single_suite_server(code, &rsa_id, &ecdsa_id);
        let client_cfg = build_client_for_fingerprint(None, roots, false, None, Some(&[suite_enum]));
        let mut client = ClientConnection::new(
            client_cfg,
            ServerName::try_from(TEST_HOST).expect("server name"),
        )
        .expect("client conn");
        let mut server = ServerConnection::new(server_cfg).expect("server conn");
        try_drive_handshake(&mut client, &mut server).unwrap_or_else(|err| {
            panic!("explicit TLS 1.2 override {iana_name} (0x{code:04x}) failed: {err}")
        });
        assert_eq!(
            u16::from(client.negotiated_cipher_suite().expect("suite").suite()),
            code
        );
        exchange_app_echo(&mut client, &mut server, b"ovr12-ping", b"ovr12-pong");
    }
}

/// Deterministic explicit `keyExchangeGroups` override contract for
/// `randomized` and `randomizedStrongShare` (including explicit pure ML-KEM as
/// the first group).
///
/// Confirms that:
/// - Explicit `keyExchangeGroups` locks `effectiveSupportedGroups` to the exact
///   user-specified order and allows explicit pure ML-KEM first (distinct from
///   automatic sampling where pure ML-KEM is middle/tail-only and never auto
///   `key_share[0]`).
/// - RFC 8446 Section 4.2.8 single-source ordered subsequence (`KeyShare` is an
///   ordered subsequence of `SupportedGroups`, ignoring GREASE) holds on every
///   connection.
/// - `randomizedStrongShare` never emits standalone `X25519` or `P256` shares
///   even when `X25519` is explicitly present in `keyExchangeGroups`.
/// - Live 0-HRR TLS 1.3 handshakes complete against pure `MLKEM1024` /
///   `MLKEM768` servers, and native JSON config parsing emits the expected
///   explicit-override warning while failing closed on `disablePqKeyExchange`
///   conflicts.
#[test]
#[allow(
    clippy::too_many_lines,
    reason = "covers pure-ML-KEM explicit overrides across Randomized and RandomizedStrongShare, wire invariants, live 0-HRR handshakes, and native JSON warning/error gates"
)]
fn randomized_explicit_pure_mlkem_override_honors_user_order_and_rfc8446_subsequence() {
    let ecdsa_id = generate_ecdsa_identity();

    for fp in [
        BrowserFingerprint::Randomized,
        BrowserFingerprint::RandomizedStrongShare,
    ] {
        // Case 1: Pure ML-KEM explicitly first followed by hybrid PQ.
        let groups_case1 = [
            TlsKeyExchangeGroup::Mlkem1024,
            TlsKeyExchangeGroup::X25519MLKEM768,
        ];
        for _ in 0..16 {
            let cfg = build_client_for_fingerprint(
                Some(fp),
                Arc::new(RootCertStore::empty()),
                false,
                Some(&groups_case1),
                None,
            );
            let ch = capture_client_hello(cfg);
            let real_groups: Vec<u16> = ch
                .supported_groups
                .into_iter()
                .filter(|&g| !is_grease_u16(g))
                .collect();
            let real_shares: Vec<u16> = ch
                .key_share_groups
                .into_iter()
                .filter(|&g| !is_grease_u16(g))
                .collect();
            assert_eq!(real_groups, vec![0x0202, 0x11ec], "{fp:?} case 1 groups");
            assert_eq!(real_shares, vec![0x0202], "{fp:?} case 1 key_share");
            assert!(is_ordered_subsequence(&real_shares, &real_groups));
        }

        // Live 0-HRR TLS 1.3 handshake against a pure MLKEM1024-only server.
        let mut srv_prov = rustls::crypto::aws_lc_rs::default_provider();
        srv_prov.kx_groups = vec![rustls::crypto::aws_lc_rs::kx_group::MLKEM1024];
        let srv_cfg = Arc::new(
            ServerConfig::builder_with_provider(Arc::new(srv_prov))
                .with_protocol_versions(&[&rustls::version::TLS13])
                .expect("server versions")
                .with_no_client_auth()
                .with_single_cert(
                    vec![ecdsa_id.cert_der.clone()],
                    PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(ecdsa_id.key_der.clone())),
                )
                .expect("server cert"),
        );
        let cli_cfg = build_client_for_fingerprint(
            Some(fp),
            Arc::clone(&ecdsa_id.roots),
            false,
            Some(&groups_case1),
            None,
        );
        let mut client = ClientConnection::new(
            cli_cfg,
            ServerName::try_from(TEST_HOST).expect("server name"),
        )
        .expect("client conn");
        let mut server = ServerConnection::new(srv_cfg).expect("server conn");
        try_drive_handshake(&mut client, &mut server)
            .unwrap_or_else(|err| panic!("{fp:?} pure MLKEM1024 handshake failed: {err}"));
        assert_eq!(
            server
                .negotiated_key_exchange_group()
                .expect("kx group")
                .name(),
            NamedGroup::MLKEM1024
        );
        assert_eq!(client.handshake_kind(), Some(HandshakeKind::Full));
        exchange_app_echo(&mut client, &mut server, b"mlkem-ping", b"mlkem-pong");

        // Case 2: Pure MLKEM768 first followed by P384 and X25519.
        let groups_case2 = [
            TlsKeyExchangeGroup::Mlkem768,
            TlsKeyExchangeGroup::P384,
            TlsKeyExchangeGroup::X25519,
        ];
        for _ in 0..16 {
            let cfg = build_client_for_fingerprint(
                Some(fp),
                Arc::new(RootCertStore::empty()),
                false,
                Some(&groups_case2),
                None,
            );
            let ch = capture_client_hello(cfg);
            let real_groups: Vec<u16> = ch
                .supported_groups
                .into_iter()
                .filter(|&g| !is_grease_u16(g))
                .collect();
            let real_shares: Vec<u16> = ch
                .key_share_groups
                .into_iter()
                .filter(|&g| !is_grease_u16(g))
                .collect();
            assert_eq!(
                real_groups,
                vec![0x0201, 0x0018, 0x001d],
                "{fp:?} case 2 groups"
            );
            assert!(is_ordered_subsequence(&real_shares, &real_groups));
            assert_eq!(real_shares[0], 0x0201, "{fp:?} case 2 primary share");
            assert!(
                !real_shares.contains(&0x001d) && !real_shares.contains(&0x0017),
                "{fp:?} case 2 must not emit X25519/P256 share: {real_shares:?}"
            );
            if fp == BrowserFingerprint::RandomizedStrongShare {
                assert_eq!(
                    real_shares,
                    vec![0x0201, 0x0018],
                    "RandomizedStrongShare must attach P384 fallback after MLKEM768"
                );
            }
        }

        // Case 3: P384 first followed by pure MLKEM1024.
        let groups_case3 = [TlsKeyExchangeGroup::P384, TlsKeyExchangeGroup::Mlkem1024];
        for _ in 0..8 {
            let cfg = build_client_for_fingerprint(
                Some(fp),
                Arc::new(RootCertStore::empty()),
                false,
                Some(&groups_case3),
                None,
            );
            let ch = capture_client_hello(cfg);
            let real_groups: Vec<u16> = ch
                .supported_groups
                .into_iter()
                .filter(|&g| !is_grease_u16(g))
                .collect();
            let real_shares: Vec<u16> = ch
                .key_share_groups
                .into_iter()
                .filter(|&g| !is_grease_u16(g))
                .collect();
            assert_eq!(real_groups, vec![0x0018, 0x0202], "{fp:?} case 3 groups");
            assert_eq!(real_shares, vec![0x0018], "{fp:?} case 3 key_share");
            assert!(is_ordered_subsequence(&real_shares, &real_groups));
        }
    }

    // Case 4: Even when X25519 is explicitly listed before P384 + MLKEM1024,
    // `randomizedStrongShare` keeps exact `supported_groups` order while
    // selecting the first `>= P-384` / PQ group as initial share (never X25519).
    let strong_mixed = [
        TlsKeyExchangeGroup::X25519,
        TlsKeyExchangeGroup::P384,
        TlsKeyExchangeGroup::Mlkem1024,
    ];
    for _ in 0..8 {
        let cfg = build_client_for_fingerprint(
            Some(BrowserFingerprint::RandomizedStrongShare),
            Arc::new(RootCertStore::empty()),
            false,
            Some(&strong_mixed),
            None,
        );
        let ch = capture_client_hello(cfg);
        let real_groups: Vec<u16> = ch
            .supported_groups
            .into_iter()
            .filter(|&g| !is_grease_u16(g))
            .collect();
        let real_shares: Vec<u16> = ch
            .key_share_groups
            .into_iter()
            .filter(|&g| !is_grease_u16(g))
            .collect();
        assert_eq!(real_groups, vec![0x001d, 0x0018, 0x0202]);
        assert_eq!(real_shares, vec![0x0018]);
        assert!(is_ordered_subsequence(&real_shares, &real_groups));
    }

    // Native JSON config gate: explicit `keyExchangeGroups: ["MLKEM1024", "X25519MLKEM768"]`
    // under `"randomized"` / `"randomizedStrongShare"` succeeds with an explicit
    // override warning, while combining with `disablePqKeyExchange: true` fails closed.
    for token in ["randomized", "randomizedStrongShare"] {
        let ok_doc = serde_json::json!({
            "general": {"schema": {"major": 1, "minor": 0}},
            "inbound": [{
                "tag": "socks-in",
                "protocol": "socks",
                "listen": {"address": "127.0.0.1", "port": 10808}
            }],
            "outbound": [{
                "tag": "tls-out",
                "protocol": "vless",
                "server": {"address": TEST_HOST, "port": 443},
                "security": {
                    "type": "tls",
                    "settings": {
                        "fingerprint": token,
                        "keyExchangeGroups": ["MLKEM1024", "X25519MLKEM768"]
                    }
                },
                "settings": {"uuid": "11111111-2222-3333-4444-555555555555"}
            }],
            "route": {"final": "tls-out"}
        });
        let parsed = parse_native_config_json(&ok_doc.to_string())
            .unwrap_or_else(|err| panic!("expected {token} explicit MLKEM config to parse: {err}"));
        assert!(
            parsed
                .warnings()
                .iter()
                .any(|w| w.to_string().contains("explicit keyExchangeGroups or cipherSuites")),
            "{token} explicit keyExchangeGroups must emit override ConfigWarning: {:?}",
            parsed.warnings()
        );

        let bad_doc = serde_json::json!({
            "general": {"schema": {"major": 1, "minor": 0}},
            "inbound": [{
                "tag": "socks-in",
                "protocol": "socks",
                "listen": {"address": "127.0.0.1", "port": 10808}
            }],
            "outbound": [{
                "tag": "tls-out",
                "protocol": "vless",
                "server": {"address": TEST_HOST, "port": 443},
                "security": {
                    "type": "tls",
                    "settings": {
                        "fingerprint": token,
                        "disablePqKeyExchange": true,
                        "keyExchangeGroups": ["MLKEM1024", "X25519MLKEM768"]
                    }
                },
                "settings": {"uuid": "11111111-2222-3333-4444-555555555555"}
            }],
            "route": {"final": "tls-out"}
        });
        assert!(
            parse_native_config_json(&bad_doc.to_string()).is_err(),
            "{token} with disablePqKeyExchange=true + PQ keyExchangeGroups must fail closed"
        );
    }
}
