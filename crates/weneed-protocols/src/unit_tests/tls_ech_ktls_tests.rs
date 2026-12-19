// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::fmt;
use std::io::{Read as _, Write as _};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use base64ct::{Base64, Encoding};
use rcgen::{
    BasicConstraints, CertificateParams, CertifiedIssuer, ExtendedKeyUsagePurpose, IsCa, KeyPair,
    PKCS_ECDSA_P256_SHA256,
};
use rustls::client::EchStatus;
use rustls::crypto::aws_lc_rs::hpke::DH_KEM_X25519_HKDF_SHA256_AES_128;
use rustls::crypto::hpke::Hpke as _;
use rustls::pki_types::pem::PemObject as _;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use rustls::sign::CertifiedKey;
use rustls::{ClientConnection, ProtocolVersion, StreamOwned};
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::{TcpListener, TcpStream};
use weneed_config_adapter::{NativeTrustPlan, StreamSecurityPlan, parse_native_config_json};

use weneed_tls_certs::ech_client::PreparedClientEch;
use weneed_tls_certs::ktls_stream::{KtlsTestBackend, ktls_fallback_warning_count, test_take_ktls_fallback_attempts};
use weneed_tls_certs::live_reload::{CertProviderBackend, LiveReloadRegistry, enter_prepare_scope};
use crate::tls_bridge::{AcceptServerTlsOutcome, accept_server_tls_async};
use weneed_tls_certs::raw_tls_config::{prepared_client_meta, prepared_server_with_admission, read_client_roots};
use weneed_stream_transport::reality_async::RustlsAsyncStream;

const TEST_UUID: &str = "b831381d-6324-4d53-ad4f-8cda48b30811";
static DIR_SEQ: AtomicU64 = AtomicU64::new(0);

struct TempDirGuard(PathBuf);

impl TempDirGuard {
    fn new(name: &str) -> Self {
        let seq = DIR_SEQ.fetch_add(1, Ordering::Relaxed);
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "weneed_d32a_unit_{name}_{}_{}_{}",
            std::process::id(),
            nanos,
            seq
        ));
        std::fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }

    fn path(&self) -> &std::path::Path {
        &self.0
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn pem_encode(label: &str, der: &[u8]) -> String {
    let encoded = Base64::encode_string(der);
    let mut out = format!("-----BEGIN {label}-----\n");
    for chunk in encoded.as_bytes().chunks(64) {
        out.push_str(std::str::from_utf8(chunk).unwrap());
        out.push('\n');
    }
    out.push_str("-----END ");
    out.push_str(label);
    out.push_str("-----\n");
    out
}

fn der_tlv(tag: u8, body: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    if body.len() < 0x80 {
        out.push(u8::try_from(body.len()).unwrap());
    } else if body.len() <= 0xff {
        out.push(0x81);
        out.push(u8::try_from(body.len()).unwrap());
    } else {
        out.push(0x82);
        out.extend_from_slice(&u16::try_from(body.len()).unwrap().to_be_bytes());
    }
    out.extend_from_slice(body);
    out
}

fn read_der_tlv(input: &[u8]) -> (u8, &[u8], &[u8]) {
    let tag = input[0];
    let first_len = input[1];
    let (len, hdr_len) = if first_len < 0x80 {
        (usize::from(first_len), 2usize)
    } else {
        let octets = usize::from(first_len & 0x7f);
        let mut len = 0usize;
        for &b in &input[2..2 + octets] {
            len = (len << 8) | usize::from(b);
        }
        (len, 2 + octets)
    };
    let end = hdr_len + len;
    (tag, &input[hdr_len..end], &input[end..])
}

fn extract_pkcs1_from_pkcs8(pkcs8_der: &[u8]) -> Vec<u8> {
    let (seq_tag, seq_body, rem) = read_der_tlv(pkcs8_der);
    assert_eq!(seq_tag, 0x30);
    assert_eq!(rem, b"");
    let (ver_tag, _, rest) = read_der_tlv(seq_body);
    assert_eq!(ver_tag, 0x02);
    let (alg_tag, _, rest) = read_der_tlv(rest);
    assert_eq!(alg_tag, 0x30);
    let (oct_tag, pkcs1, _trailing) = read_der_tlv(rest);
    assert_eq!(oct_tag, 0x04);
    pkcs1.to_vec()
}

fn encode_x25519_pkcs8_v1_der(scalar: &[u8]) -> Vec<u8> {
    let version = der_tlv(0x02, &[0x00]);
    let alg_oid = der_tlv(0x06, &[0x2b, 0x65, 0x6e]); // 1.3.101.110
    let alg = der_tlv(0x30, &alg_oid);
    let inner_sk = der_tlv(0x04, scalar);
    let outer_sk = der_tlv(0x04, &inner_sk);
    let mut seq = Vec::new();
    seq.extend_from_slice(&version);
    seq.extend_from_slice(&alg);
    seq.extend_from_slice(&outer_sk);
    der_tlv(0x30, &seq)
}

struct TestCa {
    issuer: CertifiedIssuer<'static, KeyPair>,
    ca_pem: String,
}

impl TestCa {
    fn new() -> Self {
        let ca_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
        let mut params = CertificateParams::new(Vec::<String>::new()).unwrap();
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        let issuer = CertifiedIssuer::self_signed(params, ca_key).unwrap();
        let ca_pem = pem_encode("CERTIFICATE", issuer.der().as_ref());
        Self { issuer, ca_pem }
    }

    fn issue_sec1(&self, sans: &[&str]) -> (CertificateDer<'static>, String, String) {
        let leaf_kp = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
        let mut params =
            CertificateParams::new(sans.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>())
                .unwrap();
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        let leaf = params.signed_by(&leaf_kp, &self.issuer).unwrap();
        let ecdsa = aws_lc_rs::signature::EcdsaKeyPair::from_pkcs8(
            &aws_lc_rs::signature::ECDSA_P256_SHA256_ASN1_SIGNING,
            &leaf_kp.serialize_der(),
        )
        .unwrap();
        let sec1_der: aws_lc_rs::encoding::EcPrivateKeyRfc5915Der<'static> =
            aws_lc_rs::encoding::AsDer::as_der(&ecdsa.private_key()).unwrap();
        let cert_der = leaf.der().clone();
        let cert_pem = pem_encode("CERTIFICATE", cert_der.as_ref());
        let key_pem = pem_encode("EC PRIVATE KEY", sec1_der.as_ref());
        (cert_der, cert_pem, key_pem)
    }

    fn issue_pkcs1_rsa(&self, sans: &[&str]) -> (CertificateDer<'static>, String, String) {
        let rsa = aws_lc_rs::rsa::KeyPair::generate(aws_lc_rs::rsa::KeySize::Rsa2048).unwrap();
        let pkcs8: aws_lc_rs::encoding::Pkcs8V1Der<'static> =
            aws_lc_rs::encoding::AsDer::as_der(&rsa).unwrap();
        let leaf_kp = KeyPair::try_from(pkcs8.as_ref()).unwrap();
        let mut params =
            CertificateParams::new(sans.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>())
                .unwrap();
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        let leaf = params.signed_by(&leaf_kp, &self.issuer).unwrap();
        let pkcs1 = extract_pkcs1_from_pkcs8(pkcs8.as_ref());
        let cert_der = leaf.der().clone();
        let cert_pem = pem_encode("CERTIFICATE", cert_der.as_ref());
        let key_pem = pem_encode("RSA PRIVATE KEY", &pkcs1);
        (cert_der, cert_pem, key_pem)
    }

    fn certified_key_sec1(&self, sans: &[&str]) -> (CertificateDer<'static>, Arc<CertifiedKey>) {
        let (cert_der, cert_pem, key_pem) = self.issue_sec1(sans);
        let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_slice_iter(cert_pem.as_bytes())
            .collect::<Result<Vec<_>, _>>()
            .unwrap();
        let key_der = PrivateKeyDer::from_pem_slice(key_pem.as_bytes()).unwrap();
        let signing_key = rustls::crypto::aws_lc_rs::sign::any_ecdsa_type(&key_der).unwrap();
        (cert_der, Arc::new(CertifiedKey::new(certs, signing_key)))
    }
}

struct GeneratedEchMaterial {
    config_list: Vec<u8>,
    config_list_b64: String,
    ech_keys_pem: String,
    rfc9934_pem: String,
    xray_raw_b64: String,
}

fn generate_server_ech_material(config_id: u8, public_name: &str) -> GeneratedEchMaterial {
    let suite = DH_KEM_X25519_HKDF_SHA256_AES_128;
    let (pk, sk) = suite.generate_key_pair().unwrap();
    let config_list = rustls::server::ServerEchConfig::encode_v18_config_list(
        config_id,
        suite,
        pk.0.as_ref(),
        32,
        public_name,
    )
    .unwrap();
    let single_cfg = &config_list[2..];
    let sk_raw = sk.secret_bytes();
    let mut pairs = Vec::with_capacity(4 + sk_raw.len() + single_cfg.len());
    pairs.extend_from_slice(&u16::try_from(sk_raw.len()).unwrap().to_be_bytes());
    pairs.extend_from_slice(sk_raw);
    pairs.extend_from_slice(&u16::try_from(single_cfg.len()).unwrap().to_be_bytes());
    pairs.extend_from_slice(single_cfg);

    let ech_keys_pem = pem_encode("ECH KEYS", &pairs);
    let pkcs8 = encode_x25519_pkcs8_v1_der(sk_raw);
    let rfc9934_pem = format!(
        "{}{}",
        pem_encode("PRIVATE KEY", &pkcs8),
        pem_encode("ECHCONFIG", &config_list)
    );
    let xray_raw_b64 = Base64::encode_string(&pairs);
    let config_list_b64 = Base64::encode_string(&config_list);

    GeneratedEchMaterial {
        config_list,
        config_list_b64,
        ech_keys_pem,
        rfc9934_pem,
        xray_raw_b64,
    }
}

fn parse_plans(
    server_tls_settings: Value,
    client_tls_settings: Value,
    extra_providers: Value,
) -> (
    weneed_config_adapter::RawTlsServerPlan,
    weneed_config_adapter::RawTlsClientPlan,
) {
    let mut doc = json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "certificates": null,
        "inbound": [{
            "tag": "vless-srv",
            "protocol": "vless",
            "listen": {"address": "127.0.0.1", "port": 24001},
            "security": {"type": "tls", "settings": null},
            "settings": {"users": [{"uuid": TEST_UUID}]}
        }],
        "outbound": [
            {"tag": "direct", "protocol": "direct"},
            {
                "tag": "vless-cli",
                "protocol": "vless",
                "server": {"address": "127.0.0.1", "port": 24001},
                "security": {"type": "tls", "settings": null},
                "settings": {"uuid": TEST_UUID}
            }
        ],
        "route": {"final": "direct"}
    });
    doc["certificates"] = extra_providers;
    doc["inbound"][0]["security"]["settings"] = server_tls_settings;
    doc["outbound"][1]["security"]["settings"] = client_tls_settings;
    let plan = parse_native_config_json(&doc.to_string()).unwrap();
    let StreamSecurityPlan::Tls(srv_tls) = plan.inbounds()[0].stream().unwrap().security() else {
        panic!("expected inbound TLS plan");
    };
    let StreamSecurityPlan::Tls(cli_tls) = plan.outbounds()[1].stream().unwrap().security() else {
        panic!("expected outbound TLS plan");
    };
    (
        srv_tls.raw_server().unwrap().clone(),
        cli_tls.raw_client().unwrap().clone(),
    )
}

async fn run_async_loopback_handshake(
    server_tls: Arc<weneed_tls_certs::raw_tls_config::PreparedServerTls>,
    client_plan: &weneed_config_adapter::RawTlsClientPlan,
    override_sni: Option<&str>,
    peer_ip: Option<IpAddr>,
    local_ip: Option<IpAddr>,
    echo_payload: Option<&[u8]>,
) -> std::io::Result<(
    Option<String>,
    Option<ProtocolVersion>,
    Vec<u8>,
)> {
    let endpoint = server_tls.endpoint();
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
    let addr = listener.local_addr()?;

    let meta = prepared_client_meta(client_plan)
        .map_err(|e| std::io::Error::other(format!("client meta failed: {e}")))?;
    let effective_sni = override_sni.unwrap_or_else(|| client_plan.server_name());
    let sni: ServerName<'static> = ServerName::try_from(effective_sni.to_owned())
        .map_err(|_| std::io::Error::new(std::io::ErrorKind::InvalidInput, "bad server name"))?;

    let payload_owned = echo_payload.map(<[u8]>::to_vec);
    let srv_task = tokio::spawn(async move {
        let (sock, _) = listener.accept().await?;
        let AcceptServerTlsOutcome::Established(mut srv) =
            Box::pin(accept_server_tls_async(sock, &endpoint, peer_ip, local_ip, Some(addr)))
                .await?
        else {
            return Err(std::io::Error::other("unexpected ACME outcome"));
        };
        let requested_sni = srv.requested_server_name().map(str::to_owned);
        let version = srv.negotiated_protocol_version();
        if payload_owned.is_some() {
            let mut buf = [0u8; 256];
            let n = srv.read(&mut buf).await?;
            srv.write_all(&buf[..n]).await?;
            srv.flush().await?;
            srv.shutdown().await?;
            let mut eof = [0u8; 1];
            assert_eq!(srv.read(&mut eof).await?, 0);
        }
        Ok::<_, std::io::Error>((requested_sni, version))
    });

    let tcp = TcpStream::connect(addr).await?;
    let conn = ClientConnection::new(meta.config.clone(), sni)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
    let mut cli = RustlsAsyncStream::from_client(tcp, conn).with_client_config_ktls(&meta.config);
    cli.complete_client_handshake().await?;
    let cli_leaf = cli
        .peer_certificates()
        .and_then(|chain| chain.first())
        .map_or_else(Vec::new, |cert| cert.as_ref().to_vec());
    if let Some(payload) = echo_payload {
        cli.write_all(payload).await?;
        cli.flush().await?;
        let mut echoed = vec![0u8; payload.len()];
        cli.read_exact(&mut echoed).await?;
        assert_eq!(echoed.as_slice(), payload);
        let mut eof = [0u8; 1];
        assert_eq!(cli.read(&mut eof).await?, 0);
        cli.shutdown().await?;
    } else {
        drop(cli);
    }

    let (requested_sni, version) = srv_task.await.unwrap()?;
    Ok((requested_sni, version, cli_leaf))
}

#[tokio::test]
async fn sec1_pkcs1_server_keys_and_live_reload() {
    let dir = TempDirGuard::new("sec1_pkcs1_reload");
    let ca = TestCa::new();

    // 1. SEC1 ("EC PRIVATE KEY") and PKCS#1 ("RSA PRIVATE KEY") direct loopback handshakes
    let (sec1_der, sec1_cert_pem, sec1_key_pem) = ca.issue_sec1(&["sec1.d32a.test"]);
    let cert_file = dir.path().join("sec1.crt.pem");
    let key_file = dir.path().join("sec1.key.pem");
    std::fs::write(&cert_file, &sec1_cert_pem).unwrap();
    std::fs::write(&key_file, &sec1_key_pem).unwrap();

    let registry = LiveReloadRegistry::new(&NativeTrustPlan::default()).unwrap();
    let _scope = enter_prepare_scope(&registry);

    let (srv_sec1, cli_sec1) = parse_plans(
        json!({
            "certificates": [{
                "certFile": cert_file.to_string_lossy(),
                "keyFile": key_file.to_string_lossy(),
                "autoReload": true
            }]
        }),
        json!({
            "serverName": "sec1.d32a.test",
            "trust": {"caCerts": [&ca.ca_pem]}
        }),
        json!([]),
    );
    let prepared_sec1 = Arc::new(prepared_server_with_admission(&srv_sec1).unwrap());
    let (sni1, ver1, leaf1) = run_async_loopback_handshake(
        Arc::clone(&prepared_sec1),
        &cli_sec1,
        None,
        None,
        None,
        Some(b"hello-sec1"),
    )
    .await
    .unwrap();
    assert_eq!(sni1.as_deref(), Some("sec1.d32a.test"));
    assert_eq!(ver1, Some(ProtocolVersion::TLSv1_3));
    assert_eq!(leaf1.as_slice(), sec1_der.as_ref());

    // Rotate cert + SEC1 key file on disk and trigger poll_once() live reload
    tokio::time::sleep(Duration::from_millis(25)).await;
    let (sec1_der_v2, sec1_cert_v2, sec1_key_v2) = ca.issue_sec1(&["sec1.d32a.test"]);
    assert_ne!(sec1_der_v2.as_ref(), sec1_der.as_ref());
    std::fs::write(&cert_file, &sec1_cert_v2).unwrap();
    std::fs::write(&key_file, &sec1_key_v2).unwrap();
    let reloaded = registry.poll_once();
    assert!(reloaded >= 1, "expected cert/SEC1 live reload, got {reloaded}");

    let (_, _, leaf2) = run_async_loopback_handshake(
        Arc::clone(&prepared_sec1),
        &cli_sec1,
        None,
        None,
        None,
        Some(b"hello-sec1-reloaded"),
    )
    .await
    .unwrap();
    assert_eq!(leaf2.as_slice(), sec1_der_v2.as_ref());

    // 2. PKCS#1 ("RSA PRIVATE KEY") server key loopback handshake
    let (rsa_der, rsa_cert_pem, rsa_key_pem) = ca.issue_pkcs1_rsa(&["rsa1.d32a.test"]);
    let (srv_rsa, cli_rsa) = parse_plans(
        json!({
            "certificates": [{"cert": rsa_cert_pem, "key": rsa_key_pem}]
        }),
        json!({
            "serverName": "rsa1.d32a.test",
            "trust": {"caCerts": [&ca.ca_pem]}
        }),
        json!([]),
    );
    let prepared_rsa = Arc::new(prepared_server_with_admission(&srv_rsa).unwrap());
    let (sni_rsa, ver_rsa, leaf_rsa) = run_async_loopback_handshake(
        prepared_rsa,
        &cli_rsa,
        None,
        None,
        None,
        Some(b"hello-pkcs1-rsa"),
    )
    .await
    .unwrap();
    assert_eq!(sni_rsa.as_deref(), Some("rsa1.d32a.test"));
    assert_eq!(ver_rsa, Some(ProtocolVersion::TLSv1_3));
    assert_eq!(leaf_rsa.as_slice(), rsa_der.as_ref());
}

#[tokio::test]
#[allow(
    clippy::too_many_lines,
    reason = "Multi-phase end-to-end test covering all 3 ECH key formats, retry configs, and hot reload"
)]
async fn server_ech_three_formats_retry_configs_and_live_reload() {
    let dir = TempDirGuard::new("srv_ech_3fmt");
    let ca = TestCa::new();
    let (_, inner_cert_pem, inner_key_pem) = ca.issue_sec1(&["inner.secret.test"]);
    let (_, both_cert_pem, both_key_pem) =
        ca.issue_sec1(&["inner.secret.test", "outer.ech.test"]);

    let m1 = generate_server_ech_material(11, "outer.ech.test");
    let m2 = generate_server_ech_material(22, "outer.ech.test");
    let m3 = generate_server_ech_material(33, "outer.ech.test");

    // Verify all 3 Server ECH formats (`ECH KEYS` PEM, RFC 9934 PEM, Xray raw Base64)
    for (idx, inline_key, config_b64) in [
        ("format1-ech-keys-pem", &m1.ech_keys_pem, &m1.config_list_b64),
        ("format2-rfc9934-pem", &m2.rfc9934_pem, &m2.config_list_b64),
        ("format3-xray-raw-b64", &m3.xray_raw_b64, &m3.config_list_b64),
    ] {
        let (srv_plan, cli_plan) = parse_plans(
            json!({
                "rejectUnknownSni": true,
                "certificates": [{"cert": inner_cert_pem, "key": inner_key_pem}],
                "ech": {"enabled": true, "key": inline_key}
            }),
            json!({
                "serverName": "inner.secret.test",
                "trust": {"caCerts": [&ca.ca_pem]},
                "ech": {"enabled": true, "config": config_b64}
            }),
            json!([]),
        );
        let prepared_srv = Arc::new(prepared_server_with_admission(&srv_plan).unwrap());
        let endpoint = prepared_srv.endpoint();
        let meta = prepared_client_meta(&cli_plan).unwrap();
        let roots = read_client_roots(&cli_plan).unwrap();
        let ech = PreparedClientEch::prepare_raw(&cli_plan, Some(&roots), false, false)
            .unwrap()
            .unwrap();
        let deadline = Instant::now() + Duration::from_secs(5);
        let attempt = ech.resolve_async(&meta.config, deadline).await.unwrap();

        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv_task = tokio::spawn(async move {
            let (sock, _) = listener.accept().await.unwrap();
            let AcceptServerTlsOutcome::Established(mut srv) =
                Box::pin(accept_server_tls_async(sock, &endpoint, None, None, Some(addr)))
                    .await
                    .unwrap()
            else {
                panic!("unexpected ACME outcome");
            };
            assert_eq!(srv.requested_server_name(), Some("inner.secret.test"));
            let mut buf = [0u8; 64];
            let n = srv.read(&mut buf).await.unwrap();
            srv.write_all(&buf[..n]).await.unwrap();
            srv.flush().await.unwrap();
            srv.shutdown().await.unwrap();
        });

        let attempt_cfg = attempt.config.clone();
        let status = tokio::task::spawn_blocking(move || {
            let tcp = std::net::TcpStream::connect(addr).unwrap();
            let conn =
                ClientConnection::new(attempt_cfg, ServerName::try_from("inner.secret.test").unwrap())
                    .unwrap();
            let mut io = StreamOwned::new(conn, tcp);
            let msg = format!("ech-{idx}");
            io.write_all(msg.as_bytes()).unwrap();
            io.flush().unwrap();
            assert_eq!(io.conn.ech_status(), EchStatus::Accepted);
            let mut out = vec![0u8; msg.len()];
            io.read_exact(&mut out).unwrap();
            assert_eq!(out, msg.as_bytes());
            let mut eof = [0u8; 1];
            assert_eq!(io.read(&mut eof).unwrap(), 0);
            io.conn.ech_status()
        })
        .await
        .unwrap();
        assert_eq!(status, EchStatus::Accepted);
        srv_task.await.unwrap();
    }

    // Stale client ECHConfigList -> server rejects & returns retry_configs -> retry attempt succeeds!
    let fresh = generate_server_ech_material(44, "outer.ech.test");
    let stale = generate_server_ech_material(45, "outer.ech.test");

    let (srv_retry_plan, cli_stale_plan) = parse_plans(
        json!({
            "certificates": [{"cert": both_cert_pem, "key": both_key_pem}],
            "ech": {"enabled": true, "key": fresh.ech_keys_pem}
        }),
        json!({
            "serverName": "inner.secret.test",
            "trust": {"caCerts": [&ca.ca_pem]},
            "ech": {"enabled": true, "config": stale.config_list_b64}
        }),
        json!([]),
    );
    let prepared_retry_srv = Arc::new(prepared_server_with_admission(&srv_retry_plan).unwrap());
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let addr = listener.local_addr().unwrap();

    let ep1 = prepared_retry_srv.endpoint();
    let ep2 = prepared_retry_srv.endpoint();
    let srv_task = tokio::spawn(async move {
        // Accept #1: stale ECH -> server sends outer ServerHello/cert (handshake fails ECH on client)
        let (sock1, _) = listener.accept().await.unwrap();
        let res1 = Box::pin(accept_server_tls_async(sock1, &ep1, None, None, Some(addr))).await;
        if let Ok(AcceptServerTlsOutcome::Established(mut s)) = res1 {
            let mut tmp = [0u8; 16];
            let _ = s.read(&mut tmp).await;
        }
        // Accept #2: retry attempt succeeds with inner SNI!
        let (sock2, _) = listener.accept().await.unwrap();
        let AcceptServerTlsOutcome::Established(mut srv) =
            Box::pin(accept_server_tls_async(sock2, &ep2, None, None, Some(addr)))
                .await
                .unwrap()
        else {
            panic!();
        };
        assert_eq!(srv.requested_server_name(), Some("inner.secret.test"));
        let mut buf = [0u8; 32];
        let n = srv.read(&mut buf).await.unwrap();
        srv.write_all(&buf[..n]).await.unwrap();
        srv.flush().await.unwrap();
        srv.shutdown().await.unwrap();
    });

    let meta = prepared_client_meta(&cli_stale_plan).unwrap();
    let roots = read_client_roots(&cli_stale_plan).unwrap();
    let ech = PreparedClientEch::prepare_raw(&cli_stale_plan, Some(&roots), false, false)
        .unwrap()
        .unwrap();
    let deadline = Instant::now() + Duration::from_secs(5);
    let stale_attempt = ech.resolve_async(&meta.config, deadline).await.unwrap();

    let sock1 = TcpStream::connect(addr).await.unwrap();
    let c1 = ClientConnection::new(
        stale_attempt.config.clone(),
        ServerName::try_from("inner.secret.test").unwrap(),
    )
    .unwrap();
    let mut s1 = RustlsAsyncStream::from_client(sock1, c1);
    assert!(
        s1.complete_client_handshake().await.is_err(),
        "stale ECH config must reject handshake"
    );
    drop(s1);

    let retry_bytes = stale_attempt
        .take_retry_configs()
        .expect("server must deliver ECH retry_configs matching fresh ECHConfigList");
    assert_eq!(retry_bytes, fresh.config_list);

    let retry_attempt = ech
        .build_retry_attempt(&meta.config, &retry_bytes, deadline)
        .unwrap();
    let retry_cfg = retry_attempt.config.clone();
    let retry_status = tokio::task::spawn_blocking(move || {
        let tcp = std::net::TcpStream::connect(addr).unwrap();
        let conn =
            ClientConnection::new(retry_cfg, ServerName::try_from("inner.secret.test").unwrap())
                .unwrap();
        let mut io = StreamOwned::new(conn, tcp);
        io.write_all(b"after-retry").unwrap();
        io.flush().unwrap();
        assert_eq!(io.conn.ech_status(), EchStatus::Accepted);
        let mut buf = [0u8; 11];
        io.read_exact(&mut buf).unwrap();
        assert_eq!(&buf, b"after-retry");
        let mut eof = [0u8; 1];
        assert_eq!(io.read(&mut eof).unwrap(), 0);
        io.conn.ech_status()
    })
    .await
    .unwrap();
    assert_eq!(retry_status, EchStatus::Accepted);
    srv_task.await.unwrap();

    // Hot reload of WatchedServerEchFile (`ech.keyFile` + `autoReload: true`)
    let ech_file = dir.path().join("server.ech.pem");
    std::fs::write(&ech_file, &m1.ech_keys_pem).unwrap();

    let registry = LiveReloadRegistry::new(&NativeTrustPlan::default()).unwrap();
    let _scope = enter_prepare_scope(&registry);
    let (srv_reload_plan, cli_m2_plan) = parse_plans(
        json!({
            "rejectUnknownSni": true,
            "certificates": [{"cert": inner_cert_pem, "key": inner_key_pem}],
            "ech": {"enabled": true, "keyFile": ech_file.to_string_lossy(), "autoReload": true}
        }),
        json!({
            "serverName": "inner.secret.test",
            "trust": {"caCerts": [&ca.ca_pem]},
            "ech": {"enabled": true, "config": m2.config_list_b64}
        }),
        json!([]),
    );
    let prepared_reload = Arc::new(prepared_server_with_admission(&srv_reload_plan).unwrap());

    // Before reload: m2 client fails against m1 server key
    let ep_before = prepared_reload.endpoint();
    let meta_m2 = prepared_client_meta(&cli_m2_plan).unwrap();
    let ech_m2 = PreparedClientEch::prepare_raw(&cli_m2_plan, Some(&roots), false, false)
        .unwrap()
        .unwrap();
    let a_m2 = ech_m2
        .resolve_async(&meta_m2.config, Instant::now() + Duration::from_secs(5))
        .await
        .unwrap();
    let l2 = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let a2 = l2.local_addr().unwrap();
    let h_before = tokio::spawn(async move {
        let (sock, _) = l2.accept().await.unwrap();
        let _ = Box::pin(accept_server_tls_async(sock, &ep_before, None, None, Some(a2))).await;
    });
    let s_fail = TcpStream::connect(a2).await.unwrap();
    let c_fail = ClientConnection::new(
        a_m2.config.clone(),
        ServerName::try_from("inner.secret.test").unwrap(),
    )
    .unwrap();
    let mut r_fail = RustlsAsyncStream::from_client(s_fail, c_fail);
    assert!(r_fail.complete_client_handshake().await.is_err());
    h_before.await.unwrap();

    // Rotate server ECH file to m2 and poll_once() -> client m2 now succeeds!
    tokio::time::sleep(Duration::from_millis(25)).await;
    std::fs::write(&ech_file, &m2.ech_keys_pem).unwrap();
    assert!(registry.poll_once() >= 1);

    let ep_after = prepared_reload.endpoint();
    let a_m2_ok = ech_m2
        .resolve_async(&meta_m2.config, Instant::now() + Duration::from_secs(5))
        .await
        .unwrap();
    let l3 = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let a3 = l3.local_addr().unwrap();
    let h_after = tokio::spawn(async move {
        let (sock, _) = l3.accept().await.unwrap();
        let AcceptServerTlsOutcome::Established(mut srv) =
            Box::pin(accept_server_tls_async(sock, &ep_after, None, None, Some(a3)))
                .await
                .unwrap()
        else {
            panic!();
        };
        assert_eq!(srv.requested_server_name(), Some("inner.secret.test"));
        let mut buf = [0u8; 16];
        let n = srv.read(&mut buf).await.unwrap();
        srv.write_all(&buf[..n]).await.unwrap();
        srv.flush().await.unwrap();
        srv.shutdown().await.unwrap();
        let mut eof = [0u8; 1];
        assert_eq!(srv.read(&mut eof).await.unwrap(), 0);
    });
    let s_ok = TcpStream::connect(a3).await.unwrap();
    let c_ok = ClientConnection::new(
        a_m2_ok.config,
        ServerName::try_from("inner.secret.test").unwrap(),
    )
    .unwrap();
    let mut r_ok = RustlsAsyncStream::from_client(s_ok, c_ok);
    r_ok.complete_client_handshake().await.unwrap();
    r_ok.write_all(b"ech-reloaded").await.unwrap();
    r_ok.flush().await.unwrap();
    let mut out = [0u8; 12];
    r_ok.read_exact(&mut out).await.unwrap();
    assert_eq!(&out, b"ech-reloaded");
    let mut eof = [0u8; 1];
    assert_eq!(r_ok.read(&mut eof).await.unwrap(), 0);
    r_ok.shutdown().await.unwrap();
    h_after.await.unwrap();
}

struct ScopedIpCertBackend {
    other_ck: Arc<CertifiedKey>,
    loopback_ck: Arc<CertifiedKey>,
    other_leaf: CertificateDer<'static>,
    loopback_leaf: CertificateDer<'static>,
    calls_with_loopback_peer: AtomicUsize,
}

impl fmt::Debug for ScopedIpCertBackend {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ScopedIpCertBackend")
            .field("calls", &self.calls_with_loopback_peer.load(Ordering::Relaxed))
            .finish_non_exhaustive()
    }
}

impl CertProviderBackend for ScopedIpCertBackend {
    fn resolve_provider(
        &self,
        tag: &str,
        sni: Option<&str>,
        peer_ip: Option<IpAddr>,
        _local_ip: Option<IpAddr>,
    ) -> Option<Arc<CertifiedKey>> {
        let Some(IpAddr::V4(v4)) = peer_ip else {
            return None;
        };
        match tag {
            // Only matches 198.51.100.0/24
            "prov-other-cidr" if v4.octets()[0..3] == [198, 51, 100] => {
                Some(Arc::clone(&self.other_ck))
            }
            // Matches 127.0.0.1/32
            "prov-loopback-cidr" if v4 == Ipv4Addr::LOCALHOST && sni == Some("hrr.d32a.test") => {
                self.calls_with_loopback_peer.fetch_add(1, Ordering::AcqRel);
                Some(Arc::clone(&self.loopback_ck))
            }
            _ => None,
        }
    }

    fn fallback_provider(&self, tag: &str, peer_ip: Option<IpAddr>) -> Option<Arc<CertifiedKey>> {
        if tag == "prov-loopback-cidr" && peer_ip == Some(IpAddr::V4(Ipv4Addr::LOCALHOST)) {
            Some(Arc::clone(&self.loopback_ck))
        } else if tag == "prov-other-cidr"
            && matches!(peer_ip, Some(IpAddr::V4(v4)) if v4.octets()[0..3] == [198, 51, 100])
        {
            Some(Arc::clone(&self.other_ck))
        } else {
            None
        }
    }

    fn provider_current_leaf(&self, tag: &str) -> Option<CertificateDer<'static>> {
        match tag {
            "prov-other-cidr" => Some(self.other_leaf.clone()),
            "prov-loopback-cidr" => Some(self.loopback_leaf.clone()),
            _ => None,
        }
    }

    fn provider_matches_sni_or_local_ip(
        &self,
        _tag: &str,
        sni: Option<&str>,
        _local_ip: Option<IpAddr>,
    ) -> bool {
        sni == Some("hrr.d32a.test")
    }

    fn resolve_alpn01_challenge(
        &self,
        _inplace_tags: &[Box<str>],
        _sni: Option<&str>,
        _local_ip: Option<IpAddr>,
        _listener_addr: Option<SocketAddr>,
    ) -> Option<(Arc<rustls::ServerConfig>, Box<dyn std::any::Any + Send + Sync>)> {
        None
    }
}

#[tokio::test]
#[allow(
    clippy::too_many_lines,
    reason = "End-to-end test covering rejectUnknownSni, HRR peer_ip preservation, and TLS 1.2 cipher suites"
)]
async fn server_overrides_reject_unknown_sni_hrr_source_ips_and_tls12_ciphers() {
    let ca = TestCa::new();
    let (known_der, known_cert, known_key) = ca.issue_sec1(&["known.d32a.test"]);

    // 1. `rejectUnknownSni: true` accepts matching SNI and rejects unknown SNI
    let (srv_sni, cli_known) = parse_plans(
        json!({
            "rejectUnknownSni": true,
            "certificates": [{"cert": known_cert, "key": known_key}]
        }),
        json!({
            "serverName": "known.d32a.test",
            "trust": {"caCerts": [&ca.ca_pem]}
        }),
        json!([]),
    );
    let prepared_sni = Arc::new(prepared_server_with_admission(&srv_sni).unwrap());
    let (_, _, leaf_ok) = run_async_loopback_handshake(
        Arc::clone(&prepared_sni),
        &cli_known,
        None,
        None,
        None,
        Some(b"ok"),
    )
    .await
    .unwrap();
    assert_eq!(leaf_ok.as_slice(), known_der.as_ref());

    assert!(
        run_async_loopback_handshake(
            Arc::clone(&prepared_sni),
            &cli_known,
            Some("unknown.d32a.test"),
            None,
            None,
            None,
        )
        .await
        .is_err(),
        "rejectUnknownSni must reject unknown SNI"
    );

    // 2. Server `keyExchangeGroups: ["P256"]` triggers HRR against default client
    // (X25519 share first) and preserves `peer_ip` across HRR `process_new_packets()`.
    let (other_der, other_ck) = ca.certified_key_sec1(&["hrr.d32a.test"]);
    let (loopback_der, loopback_ck) = ca.certified_key_sec1(&["hrr.d32a.test"]);
    assert_ne!(other_der.as_ref(), loopback_der.as_ref());

    let backend = Arc::new(ScopedIpCertBackend {
        other_ck,
        loopback_ck,
        other_leaf: other_der.clone(),
        loopback_leaf: loopback_der.clone(),
        calls_with_loopback_peer: AtomicUsize::new(0),
    });
    let registry = LiveReloadRegistry::new(&NativeTrustPlan::default()).unwrap();
    registry.set_cert_backend(Arc::clone(&backend) as Arc<dyn CertProviderBackend>);
    let _scope = enter_prepare_scope(&registry);

    let (_, unused_cert_a, unused_key_a) = ca.issue_sec1(&["placeholder-a.test"]);
    let (_, unused_cert_b, unused_key_b) = ca.issue_sec1(&["placeholder-b.test"]);
    let (srv_hrr, cli_hrr) = parse_plans(
        json!({
            "rejectUnknownSni": true,
            "keyExchangeGroups": ["P256"],
            "certificates": [
                {"provider": "prov-other-cidr"},
                {"provider": "prov-loopback-cidr"}
            ]
        }),
        json!({
            "serverName": "hrr.d32a.test",
            "trust": {"caCerts": [&ca.ca_pem]}
        }),
        json!([
            {
                "tag": "prov-other-cidr",
                "type": "static",
                "settings": {"cert": unused_cert_a, "key": unused_key_a}
            },
            {
                "tag": "prov-loopback-cidr",
                "type": "static",
                "settings": {"cert": unused_cert_b, "key": unused_key_b}
            }
        ]),
    );
    let prepared_hrr = Arc::new(prepared_server_with_admission(&srv_hrr).unwrap());
    let (hrr_sni, hrr_ver, hrr_leaf) = run_async_loopback_handshake(
        Arc::clone(&prepared_hrr),
        &cli_hrr,
        None,
        Some(IpAddr::V4(Ipv4Addr::LOCALHOST)),
        Some(IpAddr::V4(Ipv4Addr::LOCALHOST)),
        Some(b"hrr-peer-ip"),
    )
    .await
    .unwrap();
    assert_eq!(hrr_sni.as_deref(), Some("hrr.d32a.test"));
    assert_eq!(hrr_ver, Some(ProtocolVersion::TLSv1_3));
    assert_eq!(hrr_leaf.as_slice(), loopback_der.as_ref());
    assert!(
        backend.calls_with_loopback_peer.load(Ordering::Acquire) >= 2,
        "HRR must invoke certificate resolution again with preserved peer_ip"
    );

    // 3. Server TLS 1.2 `cipherSuites` enforcement: allows matching suite, rejects non-matching.
    let (srv_t12, cli_t12_bad) = parse_plans(
        json!({
            "minVersion": "1.2",
            "maxVersion": "1.2",
            "cipherSuites": ["TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384"],
            "certificates": [{"cert": known_cert, "key": known_key}]
        }),
        json!({
            "serverName": "known.d32a.test",
            "minVersion": "1.2",
            "maxVersion": "1.2",
            "cipherSuites": ["TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256"],
            "trust": {"caCerts": [&ca.ca_pem]}
        }),
        json!([]),
    );
    let (_, cli_t12_good) = parse_plans(
        json!({
            "certificates": [{"cert": known_cert, "key": known_key}]
        }),
        json!({
            "serverName": "known.d32a.test",
            "minVersion": "1.2",
            "maxVersion": "1.2",
            "cipherSuites": ["TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384"],
            "trust": {"caCerts": [&ca.ca_pem]}
        }),
        json!([]),
    );
    let prepared_t12 = Arc::new(prepared_server_with_admission(&srv_t12).unwrap());
    assert!(
        run_async_loopback_handshake(
            Arc::clone(&prepared_t12),
            &cli_t12_bad,
            None,
            None,
            None,
            None,
        )
        .await
        .is_err(),
        "mismatched TLS 1.2 cipherSuites must fail handshake"
    );
    let (t12_sni, t12_ver, _) = run_async_loopback_handshake(
        prepared_t12,
        &cli_t12_good,
        None,
        None,
        None,
        Some(b"tls12-aes256"),
    )
    .await
    .unwrap();
    assert_eq!(t12_sni.as_deref(), Some("known.d32a.test"));
    assert_eq!(t12_ver, Some(ProtocolVersion::TLSv1_2));
}

fn assert_valid_nss_keylog(content: &str) {
    let lines: Vec<&str> = content.lines().filter(|l| !l.is_empty()).collect();
    assert!(
        lines
            .iter()
            .any(|l| l.starts_with("CLIENT_TRAFFIC_SECRET_0 ")),
        "missing CLIENT_TRAFFIC_SECRET_0 in keylog:\n{content}"
    );
    assert!(
        lines
            .iter()
            .any(|l| l.starts_with("SERVER_TRAFFIC_SECRET_0 ")),
        "missing SERVER_TRAFFIC_SECRET_0 in keylog:\n{content}"
    );
    for line in &lines {
        let parts: Vec<&str> = line.split_whitespace().collect();
        assert_eq!(parts.len(), 3, "malformed NSS keylog line: {line}");
        assert_eq!(parts[1].len(), 64, "client_random must be 64 hex chars: {line}");
        assert!(
            parts[1]
                .bytes()
                .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')),
            "client_random must be lowercase hex: {line}"
        );
        assert!(
            !parts[2].is_empty()
                && parts[2].len().is_multiple_of(2)
                && parts[2]
                    .bytes()
                    .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')),
            "secret must be lowercase hex: {line}"
        );
    }
}

async fn verify_ktls_roundtrip<IO: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + 'static>(
    client_io: IO,
    server_io: IO,
    prepared_srv: &weneed_tls_certs::raw_tls_config::PreparedServerTls,
    cli_plan: &weneed_config_adapter::RawTlsClientPlan,
    addr: Option<SocketAddr>,
    payload: &[u8],
) -> ([KtlsTestBackend; 2], [KtlsTestBackend; 2]) {
    let endpoint = prepared_srv.endpoint();
    let meta = prepared_client_meta(cli_plan).unwrap();
    let conn = ClientConnection::new(
        Arc::clone(&meta.config),
        ServerName::try_from("ktls.d32a.test").unwrap(),
    )
    .unwrap();
    let mut client =
        RustlsAsyncStream::new(client_io, conn).with_client_config_ktls(&meta.config);
    let (server, ()) = tokio::try_join!(
        Box::pin(accept_server_tls_async(
            server_io, &endpoint, None, None, addr
        )),
        client.complete_client_handshake(),
    )
    .unwrap();
    let AcceptServerTlsOutcome::Established(mut server) = server else {
        panic!("unexpected ACME outcome");
    };
    assert_eq!(server.requested_server_name(), Some("ktls.d32a.test"));
    assert_eq!(
        server.negotiated_protocol_version(),
        Some(ProtocolVersion::TLSv1_3)
    );
    assert_eq!(
        client.negotiated_protocol_version(),
        Some(ProtocolVersion::TLSv1_3)
    );
    let (ctx, crx) = client.test_ktls_backends().unwrap();
    let (stx, srx) = server.test_ktls_backends().unwrap();
    client.write_all(payload).await.unwrap();
    client.flush().await.unwrap();
    let mut echoed = vec![0; payload.len()];
    server.read_exact(&mut echoed).await.unwrap();
    assert_eq!(echoed.as_slice(), payload);
    server.write_all(&echoed).await.unwrap();
    server.flush().await.unwrap();
    client.read_exact(&mut echoed).await.unwrap();
    assert_eq!(echoed.as_slice(), payload);
    tokio::try_join!(client.shutdown(), server.shutdown()).unwrap();
    ([ctx, crx], [stx, srx])
}

#[tokio::test(flavor = "current_thread")]
async fn tls_key_log_file_and_ktls_fallback_dedup() {
    // Keep global warning deduplication isolated from other parallel libtests.
    if std::env::var_os("WENEED_KTLS_DEDUP_CHILD").is_none() {
        assert!(std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "tls_ech_ktls_tests::tls_key_log_file_and_ktls_fallback_dedup",
                "--nocapture",
            ])
            .env("WENEED_KTLS_DEDUP_CHILD", "1")
            .status()
            .unwrap()
            .success());
        return;
    }

    let dir = TempDirGuard::new("keylog_ktls");
    let srv_keylog = dir.path().join("server.keylog");
    let cli_keylog = dir.path().join("client.keylog");
    let ca = TestCa::new();
    let (_, cert_pem, key_pem) = ca.issue_sec1(&["ktls.d32a.test"]);

    let (srv_plan, cli_plan) = parse_plans(
        json!({
            "certificates": [{"cert": cert_pem, "key": key_pem}],
            "ktls": {"tx": true, "rx": true},
            "keyLogFile": srv_keylog.to_string_lossy()
        }),
        json!({
            "serverName": "ktls.d32a.test",
            "trust": {"caCerts": [&ca.ca_pem]},
            "ktls": {"tx": true, "rx": true},
            "keyLogFile": cli_keylog.to_string_lossy()
        }),
        json!([]),
    );
    let prepared_srv = prepared_server_with_admission(&srv_plan).unwrap();

    assert_eq!(ktls_fallback_warning_count(), 0);
    assert_eq!(test_take_ktls_fallback_attempts(), [] as [&str; 0]);
    let mut seen = std::collections::HashSet::new();

    for payload in [b"ktls-conn-1", b"ktls-conn-2"] {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (client, (server, _)) =
            tokio::try_join!(TcpStream::connect(addr), listener.accept()).unwrap();
        let (client, server) =
            verify_ktls_roundtrip(client, server, &prepared_srv, &cli_plan, Some(addr), payload)
                .await;
        let attempts = test_take_ktls_fallback_attempts();
        eprintln!("kTLS client={client:?}, server={server:?}, reasons={attempts:?}");
        let fully_active = client == [KtlsTestBackend::Kernel; 2]
            && server == [KtlsTestBackend::Kernel; 2];
        assert_eq!(
            attempts.is_empty(),
            fully_active,
            "client={client:?}, server={server:?}, reasons={attempts:?}"
        );
        seen.extend(attempts);
        assert_eq!(ktls_fallback_warning_count(), seen.len(), "reasons={seen:?}");
        if fully_active && seen.is_empty() {
            break;
        }
    }

    let cli_log_text = std::fs::read_to_string(&cli_keylog).unwrap();
    let srv_log_text = std::fs::read_to_string(&srv_keylog).unwrap();
    assert_valid_nss_keylog(&cli_log_text);
    assert_valid_nss_keylog(&srv_log_text);

    // Force repeated fallback only if the first TCP connection used kTLS fully.
    if seen.is_empty() {
        for _ in 0..2 {
            let (client, server) = tokio::io::duplex(64 * 1024);
            let (client, server) = verify_ktls_roundtrip(
                client,
                server,
                &prepared_srv,
                &cli_plan,
                None,
                b"ktls-fallback",
            )
            .await;
            assert_eq!(client, [KtlsTestBackend::Rustls; 2]);
            assert_eq!(server, [KtlsTestBackend::Rustls; 2]);
            let attempts = test_take_ktls_fallback_attempts();
            eprintln!("kTLS client={client:?}, server={server:?}, reasons={attempts:?}");
            assert_eq!(attempts, ["non_tcp_transport", "non_tcp_transport"]);
            seen.extend(attempts);
            assert_eq!(ktls_fallback_warning_count(), seen.len(), "reasons={seen:?}");
        }
    }
}

#[tokio::test]
#[allow(
    clippy::too_many_lines,
    reason = "End-to-end detour ECH handshake and retry_configs verification test"
)]
async fn client_tls_ech_over_detour_uses_ech_and_retries_without_plaintext_sni_downgrade() {
    use std::future::Future;
    use std::pin::Pin;
    use std::sync::Mutex;

    use rustls::server::ServerEchObservation;
    use weneed_platform_net::hooks::PlatformDetourHub;
    use weneed_platform_net::{
        AllowAllSocketPolicy, NetworkAuthority, NetworkPath, NetworkSourceSnapshot, PathId,
        PlatformNetwork, PlatformNetworkCoverage, PlatformNetworkError,
    };
    use weneed_reality_server_flight::CancellationToken;
    use weneed_routing_core::{Destination, Host, Network};

    use crate::vless_raw_native::PreparedTlsClient;
    use crate::vless_raw_state::{RawCounters, RawSessionFacts};

    #[derive(Debug)]
    struct LoopbackDetourHub {
        addr: SocketAddr,
    }

    impl PlatformDetourHub for LoopbackDetourHub {
        fn as_any(&self) -> &(dyn std::any::Any + Send + Sync) {
            self
        }

        fn as_any_arc(self: Arc<Self>) -> Arc<dyn std::any::Any + Send + Sync> {
            self
        }

        fn connect_tcp<'a>(
            &'a self,
            _outbound_index: usize,
            _target: SocketAddr,
            _deadline: Instant,
            _cancel: CancellationToken,
        ) -> Pin<Box<dyn Future<Output = Result<TcpStream, PlatformNetworkError>> + Send + 'a>> {
            let addr = self.addr;
            Box::pin(async move {
                TcpStream::connect(addr)
                    .await
                    .map_err(|e| PlatformNetworkError::Connect {
                        kind: e.kind().into(),
                    })
            })
        }

        fn connect_tcp_destination_locked<'a>(
            &'a self,
            outbound_index: usize,
            _target: Destination,
            _deadline: Instant,
            _cancel: CancellationToken,
        ) -> Pin<Box<dyn Future<Output = Result<(TcpStream, usize), PlatformNetworkError>> + Send + 'a>>
        {
            let addr = self.addr;
            Box::pin(async move {
                let s = TcpStream::connect(addr)
                    .await
                    .map_err(|e| PlatformNetworkError::Connect {
                        kind: e.kind().into(),
                    })?;
                Ok((s, outbound_index))
            })
        }
    }

    let ca = TestCa::new();
    let (_, both_cert_pem, both_key_pem) =
        ca.issue_sec1(&["inner.detour.test", "outer.detour.test"]);
    let fresh = generate_server_ech_material(61, "outer.detour.test");
    let stale = generate_server_ech_material(62, "outer.detour.test");

    let (srv_plan, cli_stale_plan) = parse_plans(
        json!({
            "certificates": [{"cert": both_cert_pem, "key": both_key_pem}],
            "ech": {"enabled": true, "key": fresh.ech_keys_pem}
        }),
        json!({
            "serverName": "inner.detour.test",
            "trust": {"caCerts": [&ca.ca_pem]},
            "ech": {"enabled": true, "config": stale.config_list_b64}
        }),
        json!([]),
    );
    let prepared_srv = prepared_server_with_admission(&srv_plan).unwrap();
    let observed: Arc<Mutex<Vec<ServerEchObservation>>> = Arc::new(Mutex::new(Vec::new()));
    let obs_clone = Arc::clone(&observed);
    let mut cfg = (*prepared_srv.config).clone();
    let orig_ech = cfg.ech_config.as_ref().unwrap();
    cfg.ech_config = Some(Arc::new(rustls::server::ServerEchConfig {
        config: orig_ech.config.clone(),
        suite: orig_ech.suite,
        private_key: rustls::crypto::hpke::HpkePrivateKey::from(
            orig_ech.private_key.secret_bytes().to_vec(),
        ),
        retry_configs: orig_ech.retry_configs.clone(),
        observer: Some(Arc::new(move |o| {
            obs_clone.lock().unwrap().push(o.clone());
        })),
    }));
    let endpoint = weneed_tls_certs::raw_tls_config::ServerTlsEndpoint {
        config: Arc::new(cfg),
        inplace_acme_tags: Arc::from([]),
        reject_unknown_sni: false,
        registry: None,
    };

    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let addr = listener.local_addr().unwrap();
    let ep1 = endpoint.clone();
    let ep2 = endpoint.clone();
    let srv_task = tokio::spawn(async move {
        // Attempt 1: stale ECH config -> rejected with retry_configs
        let (sock1, _) = listener.accept().await.unwrap();
        let res1 = Box::pin(accept_server_tls_async(sock1, &ep1, None, None, Some(addr))).await;
        if let Ok(AcceptServerTlsOutcome::Established(mut s)) = res1 {
            let mut tmp = [0u8; 16];
            let _ = s.read(&mut tmp).await;
        }
        // Attempt 2: retried with fresh ECH config -> accepted with inner SNI!
        let (sock2, _) = listener.accept().await.unwrap();
        let AcceptServerTlsOutcome::Established(mut srv) =
            Box::pin(accept_server_tls_async(sock2, &ep2, None, None, Some(addr)))
                .await
                .unwrap()
        else {
            panic!("unexpected ACME outcome");
        };
        assert_eq!(srv.requested_server_name(), Some("inner.detour.test"));
        let mut buf = [0u8; 32];
        let n = srv.read(&mut buf).await.unwrap();
        srv.write_all(&buf[..n]).await.unwrap();
        srv.flush().await.unwrap();
        srv.shutdown().await.unwrap();
    });

    let authority = NetworkAuthority::from_snapshot(NetworkSourceSnapshot {
        source_epoch: 1,
        accepted_sequence: 1,
        default_ipv4: Some(PathId(1)),
        paths: vec![NetworkPath::new(PathId(1), None)],
        resolver_view: 1,
    })
    .unwrap();
    let platform = PlatformNetwork::new(
        Arc::new(AllowAllSocketPolicy),
        PlatformNetworkCoverage::all(),
    )
    .with_network_authority(authority)
    .with_detour_index(Some(7))
    .with_platform_detour_hub(Some(Arc::new(LoopbackDetourHub { addr })));

    let tls_client = PreparedTlsClient::prepare(&cli_stale_plan).unwrap();
    let facts = Arc::new(RawSessionFacts::new());
    let counters = RawCounters::default();
    let cancel = CancellationToken::new();
    let deadline = Instant::now() + Duration::from_secs(5);
    let target = Destination::new(Network::Tcp, Host::Ip(addr.ip()), addr.port());

    let (mut io, _lease, _resv, locked_member) = tls_client
        .connect_detour_and_authenticate(
            &platform,
            target,
            None,
            crate::vless_raw_native::TlsHandshakeContext {
                deadline,
                cancel: &cancel,
                facts: &facts,
                counters: &counters,
            },
        )
        .await
        .expect("detour TLS client must negotiate ECH and auto-retry with retry_configs");
    assert_eq!(locked_member, 7);
    io.write_all(b"detour-ech-ok").await.unwrap();
    io.flush().await.unwrap();
    let mut echoed = [0u8; 13];
    io.read_exact(&mut echoed).await.unwrap();
    assert_eq!(&echoed, b"detour-ech-ok");
    let mut eof = [0u8; 1];
    assert_eq!(io.read(&mut eof).await.unwrap(), 0);
    drop(io);
    srv_task.await.unwrap();

    let obs = observed.lock().unwrap();
    assert_eq!(obs.len(), 2, "expected 1 stale attempt + 1 retried ECH handshake");
    assert!(!obs[0].accepted);
    assert_eq!(obs[0].outer_sni.as_deref(), Some("outer.detour.test"));
    assert!(obs[1].accepted);
    assert_eq!(obs[1].outer_sni.as_deref(), Some("outer.detour.test"));
    assert_eq!(obs[1].inner_sni.as_deref(), Some("inner.detour.test"));
}

#[test]
fn server_ticketer_disabled_and_h3_preserves_generation_ticketer() {
    let ca = TestCa::new();
    let (_, cert_pem, key_pem) = ca.issue_sec1(&["tickets.test"]);

    // 1) sessionTickets: false -> ticketer MUST be disabled.
    let (srv_no_tickets, _) = parse_plans(
        json!({
            "certificates": [{"cert": cert_pem, "key": key_pem}],
            "sessionTickets": false
        }),
        json!({"serverName": "tickets.test", "trust": {"caCerts": [&ca.ca_pem]}}),
        json!([]),
    );
    let prepared_off = prepared_server_with_admission(&srv_no_tickets).unwrap();
    assert!(!prepared_off.config.ticketer.enabled());
    assert_eq!(prepared_off.config.ticketer.lifetime(), 0);
    assert!(prepared_off.config.ticketer.encrypt(b"state").is_none());

    // 2) clientAuth enabled -> ticketer MUST be disabled even if sessionTickets: true.
    let (srv_mtls, _) = parse_plans(
        json!({
            "certificates": [{"cert": cert_pem, "key": key_pem}],
            "sessionTickets": true,
            "clientAuth": {"enabled": true, "required": true, "verify": true, "trust": {"caCerts": [&ca.ca_pem]}}
        }),
        json!({"serverName": "tickets.test", "trust": {"caCerts": [&ca.ca_pem]}}),
        json!([]),
    );
    let prepared_mtls = prepared_server_with_admission(&srv_mtls).unwrap();
    assert!(!prepared_mtls.config.ticketer.enabled());
    assert!(prepared_mtls.config.ticketer.encrypt(b"mtls-state").is_none());

    // 3) Dynamic registry + for_h3(true) keeps GenerationTicketer that rotates on cert reload.
    let reg = LiveReloadRegistry::new(&NativeTrustPlan::default()).unwrap();
    let _scope = enter_prepare_scope(&reg);
    let (srv_on, _) = parse_plans(
        json!({
            "certificates": [{"cert": cert_pem, "key": key_pem}],
            "alpn": ["h2", "h3"],
            "sessionTickets": true
        }),
        json!({"serverName": "tickets.test", "trust": {"caCerts": [&ca.ca_pem]}}),
        json!([]),
    );
    let prepared_on = prepared_server_with_admission(&srv_on).unwrap();
    let h3_prepared = prepared_on.for_h3(true).unwrap();
    assert_eq!(h3_prepared.config.alpn_protocols, vec![b"h3".to_vec()]);
    let ticket = h3_prepared
        .config
        .ticketer
        .encrypt(b"h3-session")
        .expect("h3 ticketer encrypt");
    assert_eq!(
        h3_prepared.config.ticketer.decrypt(&ticket).as_deref(),
        Some(b"h3-session".as_slice())
    );
    reg.notify_server_cert_rotated("tickets.test");
    assert!(
        h3_prepared.config.ticketer.decrypt(&ticket).is_none(),
        "for_h3(true) must preserve generation-gated ticketer rotation"
    );
}

#[tokio::test(flavor = "current_thread")]
async fn server_multi_key_ech_pem_decrypts_both_primary_and_secondary_keys() {
    let ca = TestCa::new();
    let (_, cert_pem, key_pem) = ca.issue_sec1(&["outer.rot.test", "inner-a.rot.test", "inner-b.rot.test"]);
    let mat1 = generate_server_ech_material(11, "outer.rot.test");
    let mat2 = generate_server_ech_material(22, "outer.rot.test");
    let multi_pem = format!("{}{}", mat1.rfc9934_pem, mat2.rfc9934_pem);

    let (srv_plan, cli1_plan) = parse_plans(
        json!({
            "certificates": [{"cert": cert_pem, "key": key_pem}],
            "ech": {"enabled": true, "key": multi_pem}
        }),
        json!({
            "serverName": "inner-a.rot.test",
            "trust": {"caCerts": [&ca.ca_pem]},
            "ech": {"enabled": true, "config": mat1.config_list_b64}
        }),
        json!([]),
    );
    let (_, cli2_plan) = parse_plans(
        json!({"certificates": [{"cert": cert_pem, "key": key_pem}]}),
        json!({
            "serverName": "inner-b.rot.test",
            "trust": {"caCerts": [&ca.ca_pem]},
            "ech": {"enabled": true, "config": mat2.config_list_b64}
        }),
        json!([]),
    );

    let srv_prepared = prepared_server_with_admission(&srv_plan).unwrap();
    let ep = srv_prepared.endpoint();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    let srv_task = tokio::spawn(async move {
        let mut seen_snis = Vec::new();
        for _ in 0..2 {
            let (sock, _) = listener.accept().await.unwrap();
            let AcceptServerTlsOutcome::Established(mut tls) =
                Box::pin(accept_server_tls_async(sock, &ep, None, None, Some(addr)))
                    .await
                    .unwrap()
            else {
                panic!("unexpected ACME outcome");
            };
            seen_snis.push(tls.requested_server_name().map(str::to_owned));
            let mut buf = [0u8; 4];
            let n = tls.read(&mut buf).await.unwrap();
            tls.write_all(&buf[..n]).await.unwrap();
            tls.flush().await.unwrap();
            tls.shutdown().await.unwrap();
        }
        seen_snis
    });

    for (cli_plan, expected_inner) in [(&cli1_plan, "inner-a.rot.test"), (&cli2_plan, "inner-b.rot.test")] {
        let meta = prepared_client_meta(cli_plan).unwrap();
        let roots = read_client_roots(cli_plan).unwrap();
        let ech = PreparedClientEch::prepare_raw(cli_plan, Some(&roots), false, false)
            .unwrap()
            .expect("client ECH");
        let attempt = ech
            .resolve_async(&meta.config, Instant::now() + Duration::from_secs(5))
            .await
            .unwrap();
        let attempt_cfg = Arc::clone(&attempt.config);
        let expected_owned = expected_inner.to_owned();
        let status = tokio::task::spawn_blocking(move || {
            let tcp = std::net::TcpStream::connect(addr).unwrap();
            let conn = ClientConnection::new(
                attempt_cfg,
                ServerName::try_from(expected_owned.clone()).unwrap(),
            )
            .unwrap();
            let mut io = StreamOwned::new(conn, tcp);
            io.write_all(b"ping").unwrap();
            io.flush().unwrap();
            let mut echo = [0u8; 4];
            io.read_exact(&mut echo).unwrap();
            assert_eq!(&echo, b"ping");
            let mut eof = [0u8; 1];
            assert_eq!(io.read(&mut eof).unwrap(), 0);
            io.conn.ech_status()
        })
        .await
        .unwrap();
        assert_eq!(
            status,
            EchStatus::Accepted,
            "multi-key server must accept ECH for {expected_inner}"
        );
    }

    let seen_snis = srv_task.await.unwrap();
    assert_eq!(
        seen_snis,
        vec![
            Some("inner-a.rot.test".to_owned()),
            Some("inner-b.rot.test".to_owned()),
        ]
    );
}

#[cfg(feature = "transport-quic")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn vless_quic_server_hot_reloads_certificate_per_connection() {
    let dir = TempDirGuard::new("quic_hot_reload");
    let cert_path = dir.path().join("srv.crt");
    let key_path = dir.path().join("srv.key");

    let ca = TestCa::new();
    let (leaf1_der, cert1_pem, key1_pem) = ca.issue_sec1(&["quic-reload.test"]);
    let (leaf2_der, cert2_pem, key2_pem) = ca.issue_sec1(&["quic-reload.test"]);
    assert_ne!(leaf1_der.as_ref(), leaf2_der.as_ref());
    std::fs::write(&cert_path, &cert1_pem).unwrap();
    std::fs::write(&key_path, &key1_pem).unwrap();

    let reg = LiveReloadRegistry::new(&NativeTrustPlan::default()).unwrap();
    let _scope = enter_prepare_scope(&reg);
    let (srv_plan, cli_plan) = parse_plans(
        json!({
            "certificates": [{
                "certFile": cert_path.to_string_lossy(),
                "keyFile": key_path.to_string_lossy(),
                "autoReload": true
            }],
            "alpn": ["h3"]
        }),
        json!({
            "serverName": "quic-reload.test",
            "alpn": ["h3"],
            "trust": {"caCerts": [&ca.ca_pem]}
        }),
        json!([]),
    );
    let prepared_tls = prepared_server_with_admission(&srv_plan).unwrap();
    let limits =
        crate::plain_vless_server::PlainVlessServerPolicy::new(16, 16, Duration::from_millis(50))
            .unwrap();
    let quic_cfg = crate::vless_quic::server::Config::new_with_prepared_tls_and_limits(
        prepared_tls,
        &weneed_config_adapter::QuicPlan::default(),
        limits,
        true,
        None,
        weneed_config_adapter::NativeQuicGeneralPlan::default(),
        weneed_config_adapter::GeneralQuicLimits::default(),
        16,
        None,
    )
    .unwrap();
    let std_udp = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let server_addr = std_udp.local_addr().unwrap();
    let stop = weneed_reality_server_flight::CancellationToken::new();
    let srv_stop = stop.clone();
    let obs = crate::raw_server_async_observe::RawServerAsyncObserver::new(16, 16);
    let srv_task = tokio::spawn(async move {
        let _ = crate::vless_quic::server::serve_accepted_streams(
            std_udp,
            quic_cfg,
            limits,
            Duration::from_millis(200),
            srv_stop,
            obs,
            |_stream, _peer, _permits, _at, _cancel| async {},
        )
        .await;
    });

    let cli_meta = prepared_client_meta(&cli_plan).unwrap();
    let quic_cli_crypto =
        quinn::crypto::rustls::QuicClientConfig::try_from((*cli_meta.config).clone()).unwrap();
    let quic_cli_cfg = quinn::ClientConfig::new(Arc::new(quic_cli_crypto));

    let connect_and_get_leaf = |cfg: quinn::ClientConfig, addr: SocketAddr| async move {
        let mut ep = quinn::Endpoint::client(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))).unwrap();
        ep.set_default_client_config(cfg);
        let conn = ep.connect(addr, "quic-reload.test").unwrap().await.unwrap();
        let peer_certs = conn
            .peer_identity()
            .unwrap()
            .downcast::<Vec<CertificateDer<'static>>>()
            .unwrap();
        let leaf = peer_certs[0].clone();
        conn.close(0u32.into(), b"done");
        ep.wait_idle().await;
        leaf
    };

    let got1 = connect_and_get_leaf(quic_cli_cfg.clone(), server_addr).await;
    assert_eq!(got1.as_ref(), leaf1_der.as_ref(), "first QUIC handshake should serve cert #1");

    // Hot-reload certificate files on disk without restarting the QUIC listener.
    std::fs::write(&cert_path, &cert2_pem).unwrap();
    std::fs::write(&key_path, &key2_pem).unwrap();
    assert!(reg.poll_once() >= 1, "LiveReloadRegistry must reload updated cert files");

    let got2 = connect_and_get_leaf(quic_cli_cfg, server_addr).await;
    assert_eq!(
        got2.as_ref(),
        leaf2_der.as_ref(),
        "second QUIC handshake must serve reloaded cert #2 per-connection"
    );

    stop.cancel();
    let _ = srv_task.await;
}

fn assert_vless_live_vision_user_toggle() {
    use weneed_config_adapter::{
        ApiNullableUpdate, ApiUserCreateRequest, ApiUserPatchRequest, NativeConnectionPolicyPlan,
    };
    use zeroize::Zeroizing;

    let vless_json = json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "inbound": [{
            "tag": "vless-ktls-dyn",
            "protocol": "vless",
            "listen": {"address": "127.0.0.1", "port": 18443},
            "security": {
                "type": "tls",
                "settings": {
                    "certificates": [{"cert": "placeholder", "key": "placeholder"}],
                    "ktls": {"tx": true, "rx": true}
                }
            },
            "settings": {"users": [{"uuid": TEST_UUID}]}
        }],
        "outbound": [{"tag": "direct", "protocol": "direct"}],
        "route": {"final": "direct"}
    });
    let parsed_vless =
        parse_native_config_json(&vless_json.to_string()).expect("parse VLESS kTLS config");
    let vless_plan = parsed_vless
        .inbounds()
        .first()
        .and_then(|ib| ib.vless())
        .expect("VLESS inbound plan");
    let vless_rt =
        crate::VlessInboundRuntime::from_plan(vless_plan).expect("build VlessInboundRuntime");
    assert!(
        !vless_rt.has_vision_users(),
        "VLESS inbound with only non-Vision startup user must initially report has_vision_users=false"
    );

    let policy = NativeConnectionPolicyPlan::default();
    let add_vision_vless = ApiUserCreateRequest {
        expected_config_gen: None,
        username: None,
        password: None,
        token: None,
        max_realms: None,
        uuid: Some(Zeroizing::new(
            "22222222-3333-4444-8555-666666666666".to_owned(),
        )),
        name: Some("dyn-vision".to_owned()),
        flow: Some("vision".to_owned()),
        enabled: true,
        not_before_unix_ms: None,
        expires_at_unix_ms: None,
        policy: None,
        public_key: None,
        pre_shared_key: None,
        endpoint: None,
        allowed_ips: None,
        persistent_keepalive_secs: None,
        reserved: None,
    };
    let (added, _) = vless_rt
        .add_user(&add_vision_vless, &policy)
        .expect("dynamically add Vision user to VLESS inbound");
    assert!(vless_rt.has_vision_users());

    let patch_plain = ApiUserPatchRequest {
        expected_config_gen: None,
        password: None,
        token: None,
        max_realms: None,
        name: None,
        flow: Some(String::new()),
        enabled: None,
        not_before_unix_ms: ApiNullableUpdate::Omitted,
        expires_at_unix_ms: ApiNullableUpdate::Omitted,
        policy: ApiNullableUpdate::Omitted,
        public_key: None,
        pre_shared_key: ApiNullableUpdate::Omitted,
        endpoint: ApiNullableUpdate::Omitted,
        allowed_ips: None,
        persistent_keepalive_secs: None,
        reserved: None,
    };
    vless_rt
        .patch_user(&added.account_id, &patch_plain, &policy, 0)
        .expect("patch dynamic user back to empty flow");
    assert!(!vless_rt.has_vision_users());

    let patch_vision = ApiUserPatchRequest {
        flow: Some("vision".to_owned()),
        ..patch_plain
    };
    vless_rt
        .patch_user(TEST_UUID, &patch_vision, &policy, 0)
        .expect("patch startup VLESS user to vision flow");
    assert!(vless_rt.has_vision_users());
}

fn assert_trojan_live_vision_user_toggle() {
    use weneed_config_adapter::{ApiUserCreateRequest, NativeConnectionPolicyPlan};
    use zeroize::Zeroizing;

    let trojan_json = json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "inbound": [{
            "tag": "trojan-ktls-dyn",
            "protocol": "trojan",
            "listen": {"address": "127.0.0.1", "port": 18444},
            "security": {
                "type": "tls",
                "settings": {
                    "certificates": [{"cert": "placeholder", "key": "placeholder"}],
                    "ktls": {"tx": true, "rx": true}
                }
            },
            "settings": {"users": [{"password": "initial-plain-password"}]}
        }],
        "outbound": [{"tag": "direct", "protocol": "direct"}],
        "route": {"final": "direct"}
    });
    let parsed_trojan =
        parse_native_config_json(&trojan_json.to_string()).expect("parse Trojan kTLS config");
    let trojan_plan = parsed_trojan
        .inbounds()
        .first()
        .and_then(|ib| ib.trojan())
        .expect("Trojan inbound plan");
    let trojan_rt = crate::trojan_accounts::TrojanInboundRuntime::from_plan(trojan_plan, None);
    assert!(!trojan_rt.has_vision_users());

    let policy = NativeConnectionPolicyPlan::default();
    let add_vision_trojan = ApiUserCreateRequest {
        expected_config_gen: None,
        username: None,
        password: Some(Zeroizing::new("dyn-vision-password".to_owned())),
        token: None,
        max_realms: None,
        uuid: None,
        name: Some("dyn-trojan-vision".to_owned()),
        flow: Some("vision".to_owned()),
        enabled: true,
        not_before_unix_ms: None,
        expires_at_unix_ms: None,
        policy: None,
        public_key: None,
        pre_shared_key: None,
        endpoint: None,
        allowed_ips: None,
        persistent_keepalive_secs: None,
        reserved: None,
    };
    trojan_rt
        .add_user(&add_vision_trojan, &policy)
        .expect("dynamically add Vision user to Trojan inbound");
    assert!(trojan_rt.has_vision_users());
}

async fn assert_dynamic_vision_override_keeps_rustls() {
    let ca = TestCa::new();
    let (_, cert_pem, key_pem) = ca.issue_sec1(&["dyn-ktls-vision.test"]);
    let (srv_plan, cli_plan) = parse_plans(
        json!({
            "certificates": [{"cert": cert_pem, "key": key_pem}],
            "ktls": {"tx": true, "rx": true}
        }),
        json!({
            "serverName": "dyn-ktls-vision.test",
            "trust": {"caCerts": [&ca.ca_pem]}
        }),
        json!([]),
    );
    let srv_prepared =
        prepared_server_with_admission(&srv_plan).expect("prepare kTLS server config");
    let ep = srv_prepared.endpoint();
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind TLS listener");
    let addr = listener.local_addr().expect("listener addr");

    let srv_task = tokio::spawn(async move {
        let (sock, _) = listener.accept().await.expect("accept client");
        let AcceptServerTlsOutcome::Established(mut tls) = Box::pin(
            crate::tls_bridge::accept_server_tls_async_with_vision(
                sock,
                &ep,
                None,
                None,
                Some(addr),
                true,
            ),
        )
        .await
        .expect("accept TLS 1.3 handshake with dynamic vision override")
        else {
            panic!("unexpected ACME outcome");
        };
        assert!(tls.vision_flow_enabled());
        assert_eq!(
            tls.test_ktls_backends(),
            Some((KtlsTestBackend::Rustls, KtlsTestBackend::Rustls)),
            "dynamic Vision override must keep TLS 1.3 stream on Rustls rather than activating AF_KTLS"
        );
        let mut buf = [0u8; 4];
        tls.read_exact(&mut buf).await.expect("read ping");
        tls.write_all(&buf).await.expect("write pong");
        tls.flush().await.expect("flush pong");
        tls.shutdown().await.expect("shutdown server TLS");
        let mut eof = [0u8; 16];
        assert_eq!(
            tls.read(&mut eof)
                .await
                .expect("drain client close_notify to EOF"),
            0,
            "expected clean client TLS EOF"
        );
    });

    let cli_meta = prepared_client_meta(&cli_plan).expect("prepare client TLS");
    let cli_cfg = Arc::clone(&cli_meta.config);
    tokio::task::spawn_blocking(move || {
        let tcp = std::net::TcpStream::connect(addr).expect("connect server");
        let conn = ClientConnection::new(
            cli_cfg,
            ServerName::try_from("dyn-ktls-vision.test").expect("server name"),
        )
        .expect("client conn");
        let mut io = StreamOwned::new(conn, tcp);
        io.write_all(b"ping").expect("write ping");
        io.flush().expect("flush ping");
        let mut got = [0u8; 4];
        io.read_exact(&mut got).expect("read pong");
        assert_eq!(&got, b"ping");
        io.conn.send_close_notify();
        io.flush().expect("flush client close_notify");
        let mut eof = [0u8; 16];
        assert_eq!(
            io.read(&mut eof)
                .expect("drain server close_notify to EOF"),
            0,
            "expected clean server TLS EOF"
        );
    })
    .await
    .expect("client task joined");
    srv_task.await.expect("server task joined");
}

#[tokio::test(flavor = "current_thread")]
async fn dynamic_vless_and_trojan_vision_users_toggle_ktls_gating_and_preserve_direct_control() {
    assert_vless_live_vision_user_toggle();
    assert_trojan_live_vision_user_toggle();
    assert_dynamic_vision_override_keeps_rustls().await;
}
