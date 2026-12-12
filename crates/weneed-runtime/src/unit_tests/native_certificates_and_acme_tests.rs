#![forbid(unsafe_code)]
// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

#![cfg_attr(
    not(feature = "experimental-vless-raw-async"),
    allow(
        dead_code,
        unused_imports,
        reason = "helpers are used only when experimental-vless-raw-async feature is enabled"
    )
)]

use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use aws_lc_rs::digest::{self, SHA1_FOR_LEGACY_USE_ONLY, SHA256};
use base64ct::{Base64, Base64UrlUnpadded, Encoding};
use rustls::pki_types::pem::PemObject as _;
use rustls::pki_types::{CertificateDer, ServerName};
use rustls::{ClientConfig, ClientConnection, RootCertStore, StreamOwned};
use weneed_config_adapter::{CertKeyType, DomainPatternPlan, load_core_config_json_at};
use weneed_routing_core::FirstAddress;
use x509_parser::prelude::FromDer as _;

use crate::cert_crypto::{
    DerReader, ManagedSigningKey, SanEntry, alidns_sign_query, build_csr, build_ocsp_request,
    build_tls_alpn01_challenge_cert, compute_ari_cert_id, der_integer_unsigned, der_seq_vecs,
    der_tlv, extract_ocsp_responder_url, format_rfc3339_secs, now_unix_secs, pem_encode,
    sign_local_ca_leaf, validate_and_load_local_ca, verify_ocsp_response,
};
use crate::cert_manager::TlsAlpn01Coordinator;
use crate::{
    AllowAllSocketPolicy, ConfiguredCoreInstanceBuilder, CoreHostPolicy, CoreInstanceBuilder,
    CoreSocksExecutionMode, PlatformNetwork, PlatformNetworkCoverage, SocksHandshakePolicy,
    SocksListenerPolicy, SocksSessionPolicy,
};

fn temp_dir(tag: &str) -> PathBuf {
    static SEQ: AtomicUsize = AtomicUsize::new(0);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let pid = std::process::id();
    let n = SEQ.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!("weneed-180-{tag}-{pid}-{nanos}-{n}"));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

struct TempDirGuard(PathBuf);

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn free_v4_port() -> u16 {
    crate::test_ports::free_v4_tcp_port()
}

fn json_escape_path(p: &std::path::Path) -> String {
    serde_json::to_string(&p.to_string_lossy().as_ref()).unwrap()
}

fn default_platform() -> PlatformNetwork {
    PlatformNetwork::new(
        Arc::new(AllowAllSocketPolicy),
        PlatformNetworkCoverage::all(),
    )
}

fn test_policy() -> CoreHostPolicy {
    let poll = Duration::from_millis(10);
    let hs = SocksHandshakePolicy::new(Duration::from_secs(4), poll).unwrap();
    let ss = SocksSessionPolicy::new(hs, Duration::from_secs(6), poll).unwrap();
    let lp = SocksListenerPolicy::new(32, 32, poll, Duration::from_secs(6), ss).unwrap();
    CoreHostPolicy::new(32, lp, poll, poll, Duration::from_secs(8)).unwrap()
}

#[cfg(feature = "experimental-vless-raw-async")]
fn start_native_core(cfg_json: &str, dir: &std::path::Path) -> crate::CoreInstance {
    let plan = load_core_config_json_at(cfg_json, dir).unwrap();
    let builder = if plan.dns().is_some() {
        ConfiguredCoreInstanceBuilder::new(plan, FirstAddress, default_platform(), test_policy())
            .with_socks_execution_mode(CoreSocksExecutionMode::NativeVlessRawExperimental)
            .prepare()
            .unwrap()
    } else {
        struct NoDns;
        impl weneed_routing_core::Resolver for NoDns {
            fn lookup(
                &self,
                _: &weneed_routing_core::DomainName,
                _: weneed_routing_core::ResolveQuery,
            ) -> Result<Vec<IpAddr>, weneed_routing_core::ResolveError> {
                Err(weneed_routing_core::ResolveError::failed("no dns"))
            }
        }
        CoreInstanceBuilder::new(plan, NoDns, FirstAddress, default_platform(), test_policy())
            .with_socks_execution_mode(CoreSocksExecutionMode::NativeVlessRawExperimental)
            .prepare()
            .unwrap()
    };
    builder.start().unwrap()
}

// Build an X.509 v3 Certificate with arbitrary extensions via ManagedSigningKey.
fn build_ca_cert_with_key(
    cn: &str,
    ca_key: &ManagedSigningKey,
) -> (CertificateDer<'static>, String) {
    let ca_spki_der = ca_key.spki_der();
    let (_, parsed_spki) = x509_parser::prelude::SubjectPublicKeyInfo::from_der(&ca_spki_der)
        .map_err(|_| ())
        .map_or((Vec::new(), None), |(_, spki)| {
            (spki.subject_public_key.data.as_ref().to_vec(), Some(spki))
        });
    let _ = parsed_spki;
    let key_hash = {
        let spki = ca_key.spki_der();
        let mut r = DerReader::new(&spki);
        let body = r.expect_tag(0x30).unwrap();
        let mut inner = DerReader::new(body);
        let _ = inner.read_tlv().unwrap();
        let bs = inner.expect_tag(0x03).unwrap();
        digest::digest(&SHA1_FOR_LEGACY_USE_ONLY, &bs[1..])
            .as_ref()
            .to_vec()
    };

    let mut serial = [0u8; 8];
    serial[0] = 0x11;
    serial[7] = 0x01;

    let now = now_unix_secs();
    let validity = der_seq_vecs(&[
        der_tlv(0x18, format_asn1_gen_time(now.saturating_sub(120)).as_bytes()),
        der_tlv(0x18, format_asn1_gen_time(now + 10 * 86_400).as_bytes()),
    ]);
    let name = der_seq_vecs(&[der_tlv(
        0x31,
        &der_seq_vecs(&[
            der_tlv(0x06, &[0x55, 0x04, 0x03]),
            der_tlv(0x0C, cn.as_bytes()),
        ]),
    )]);
    // BasicConstraints CA:TRUE (critical)
    let bc_ext = der_seq_vecs(&[
        der_tlv(0x06, &[0x55, 0x1D, 0x13]),
        vec![0x01, 0x01, 0xFF],
        der_tlv(0x04, &der_seq_vecs(&[vec![0x01, 0x01, 0xFF]])),
    ]);
    // KeyUsage: digitalSignature + keyCertSign + cRLSign (bits 0,5,6 => 0x86, unused=1)
    let ku_ext = der_seq_vecs(&[
        der_tlv(0x06, &[0x55, 0x1D, 0x0F]),
        vec![0x01, 0x01, 0xFF],
        der_tlv(0x04, &der_tlv(0x03, &[0x01, 0x86])),
    ]);
    // SKI
    let ski_ext = der_seq_vecs(&[
        der_tlv(0x06, &[0x55, 0x1D, 0x0E]),
        der_tlv(0x04, &der_tlv(0x04, &key_hash)),
    ]);
    let exts = der_tlv(0xA3, &der_seq_vecs(&[bc_ext, ku_ext, ski_ext]));
    let sig_alg = ca_key.x509_sig_alg_der();
    let tbs = der_seq_vecs(&[
        der_tlv(0xA0, &der_integer_unsigned(&[2])),
        der_integer_unsigned(&serial),
        sig_alg.clone(),
        name.clone(),
        validity,
        name,
        ca_key.spki_der(),
        exts,
    ]);
    let sig = ca_key.sign_x509(&tbs).unwrap();
    let mut bs_body = Vec::with_capacity(1 + sig.len());
    bs_body.push(0);
    bs_body.extend_from_slice(&sig);
    let cert_der = der_seq_vecs(&[tbs, sig_alg, der_tlv(0x03, &bs_body)]);
    let cert_pem = pem_encode("CERTIFICATE", &cert_der);
    (CertificateDer::from(cert_der), cert_pem)
}

#[allow(
    clippy::too_many_lines,
    reason = "DER construction of test X.509 leaf certificate with SAN and AIA OCSP extensions"
)]
fn build_leaf_cert_with_aia_ocsp(
    ca_der: &[u8],
    ca_key: &ManagedSigningKey,
    sans: &[SanEntry],
    ocsp_url: Option<&str>,
    serial_num: u64,
    validity_secs: u64,
) -> (CertificateDer<'static>, ManagedSigningKey, String, String) {
    let (_, ca_parsed) = x509_parser::parse_x509_certificate(ca_der).unwrap();
    let ca_ski = digest::digest(
        &SHA1_FOR_LEGACY_USE_ONLY,
        ca_parsed
            .tbs_certificate
            .subject_pki
            .subject_public_key
            .data
            .as_ref(),
    )
    .as_ref()
    .to_vec();

    let leaf_key = ManagedSigningKey::generate(CertKeyType::P256).unwrap();
    let leaf_ski = digest::digest(&SHA1_FOR_LEGACY_USE_ONLY, leaf_key.public_key_raw_bytes())
        .as_ref()
        .to_vec();
    let now = now_unix_secs();
    let validity = der_seq_vecs(&[
        der_tlv(0x18, format_asn1_gen_time(now.saturating_sub(60)).as_bytes()),
        der_tlv(0x18, format_asn1_gen_time(now + validity_secs).as_bytes()),
    ]);
    let cn = sans.first().map_or("", |s| match s {
        SanEntry::Dns(d) => d.as_str(),
        SanEntry::Ip(_) => "",
    });
    let subject = if cn.is_empty() {
        der_seq_vecs(&[])
    } else {
        der_seq_vecs(&[der_tlv(
            0x31,
            &der_seq_vecs(&[
                der_tlv(0x06, &[0x55, 0x04, 0x03]),
                der_tlv(0x0C, cn.as_bytes()),
            ]),
        )])
    };

    let bc_ext = der_seq_vecs(&[
        der_tlv(0x06, &[0x55, 0x1D, 0x13]),
        vec![0x01, 0x01, 0xFF],
        der_tlv(0x04, &der_seq_vecs(&[])),
    ]);
    let ku_ext = der_seq_vecs(&[
        der_tlv(0x06, &[0x55, 0x1D, 0x0F]),
        vec![0x01, 0x01, 0xFF],
        der_tlv(0x04, &der_tlv(0x03, &[0x07, 0x80])),
    ]);
    let eku_ext = der_seq_vecs(&[
        der_tlv(0x06, &[0x55, 0x1D, 0x25]),
        der_tlv(
            0x04,
            &der_seq_vecs(&[der_tlv(0x06, &[0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x01])]),
        ),
    ]);
    let ski_ext = der_seq_vecs(&[
        der_tlv(0x06, &[0x55, 0x1D, 0x0E]),
        der_tlv(0x04, &der_tlv(0x04, &leaf_ski)),
    ]);
    let aki_ext = der_seq_vecs(&[
        der_tlv(0x06, &[0x55, 0x1D, 0x23]),
        der_tlv(0x04, &der_seq_vecs(&[der_tlv(0x80, &ca_ski)])),
    ]);
    let mut san_items = Vec::new();
    for s in sans {
        match s {
            SanEntry::Dns(d) => san_items.push(der_tlv(0x82, d.as_bytes())),
            SanEntry::Ip(IpAddr::V4(v4)) => san_items.push(der_tlv(0x87, &v4.octets())),
            SanEntry::Ip(IpAddr::V6(v6)) => san_items.push(der_tlv(0x87, &v6.octets())),
        }
    }
    let mut ext_list = vec![
        bc_ext,
        ku_ext,
        eku_ext,
        ski_ext,
        aki_ext,
        der_seq_vecs(&[
            der_tlv(0x06, &[0x55, 0x1D, 0x11]),
            der_tlv(0x04, &der_seq_vecs(&san_items)),
        ]),
    ];
    if let Some(url) = ocsp_url {
        let aia_ad = der_seq_vecs(&[
            der_tlv(0x06, &[0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x30, 0x01]),
            der_tlv(0x86, url.as_bytes()),
        ]);
        ext_list.push(der_seq_vecs(&[
            der_tlv(0x06, &[0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x01, 0x01]),
            der_tlv(0x04, &der_seq_vecs(&[aia_ad])),
        ]));
    }
    let exts = der_tlv(0xA3, &der_seq_vecs(&ext_list));
    let sig_alg = ca_key.x509_sig_alg_der();
    let tbs = der_seq_vecs(&[
        der_tlv(0xA0, &der_integer_unsigned(&[2])),
        der_integer_unsigned(&serial_num.to_be_bytes()),
        sig_alg.clone(),
        ca_parsed.tbs_certificate.subject.as_raw().to_vec(),
        validity,
        subject,
        leaf_key.spki_der(),
        exts,
    ]);
    let sig = ca_key.sign_x509(&tbs).unwrap();
    let mut bs = Vec::with_capacity(1 + sig.len());
    bs.push(0);
    bs.extend_from_slice(&sig);
    let cert_der = der_seq_vecs(&[tbs, sig_alg, der_tlv(0x03, &bs)]);
    let leaf_pem = pem_encode("CERTIFICATE", &cert_der);
    let ca_pem = pem_encode("CERTIFICATE", ca_der);
    let chain_pem = format!("{leaf_pem}{ca_pem}");
    let key_pem = leaf_key.pem_str().to_owned();
    (CertificateDer::from(cert_der), leaf_key, chain_pem, key_pem)
}

fn format_asn1_gen_time(unix_secs: u64) -> String {
    let rfc = format_rfc3339_secs(unix_secs);
    // "YYYY-MM-DDTHH:MM:SSZ" -> "YYYYMMDDHHMMSSZ"
    rfc.chars().filter(|&c| c.is_ascii_digit() || c == 'Z').collect()
}

#[derive(Clone, Copy)]
enum MockOcspCertStatus {
    Good,
    Revoked,
}

fn build_signed_ocsp_response(
    leaf_der: &[u8],
    issuer_der: &[u8],
    issuer_key: &ManagedSigningKey,
    status: MockOcspCertStatus,
    this_update_unix: u64,
    next_update_unix: Option<u64>,
) -> Vec<u8> {
    let (_, leaf) = x509_parser::parse_x509_certificate(leaf_der).unwrap();
    let (_, issuer) = x509_parser::parse_x509_certificate(issuer_der).unwrap();
    let name_hash = digest::digest(&SHA1_FOR_LEGACY_USE_ONLY, issuer.tbs_certificate.subject.as_raw());
    let key_hash = digest::digest(
        &SHA1_FOR_LEGACY_USE_ONLY,
        issuer.tbs_certificate.subject_pki.subject_public_key.data.as_ref(),
    );
    let cert_id = der_seq_vecs(&[
        der_seq_vecs(&[
            der_tlv(0x06, &[0x2B, 0x0E, 0x03, 0x02, 0x1A]),
            vec![0x05, 0x00],
        ]),
        der_tlv(0x04, name_hash.as_ref()),
        der_tlv(0x04, key_hash.as_ref()),
        der_tlv(0x02, leaf.tbs_certificate.raw_serial()),
    ]);
    let cert_status = match status {
        MockOcspCertStatus::Good => vec![0x80, 0x00],
        MockOcspCertStatus::Revoked => {
            let rev_time = der_tlv(0x18, format_asn1_gen_time(this_update_unix).as_bytes());
            der_tlv(0xA1, &rev_time)
        }
    };
    let this_u = der_tlv(0x18, format_asn1_gen_time(this_update_unix).as_bytes());
    let mut sr_parts = vec![cert_id, cert_status, this_u];
    if let Some(nu) = next_update_unix {
        let nu_t = der_tlv(0x18, format_asn1_gen_time(nu).as_bytes());
        sr_parts.push(der_tlv(0xA0, &nu_t));
    }
    let single_resp = der_seq_vecs(&sr_parts);
    let responses = der_seq_vecs(&[single_resp]);
    let responder_id = der_tlv(0xA1, issuer.tbs_certificate.subject.as_raw());
    let produced_at = der_tlv(0x18, format_asn1_gen_time(this_update_unix).as_bytes());
    let tbs_resp = der_seq_vecs(&[responder_id, produced_at, responses]);
    let sig_alg = issuer_key.x509_sig_alg_der();
    let sig = issuer_key.sign_x509(&tbs_resp).unwrap();
    let mut sig_bs = Vec::with_capacity(1 + sig.len());
    sig_bs.push(0);
    sig_bs.extend_from_slice(&sig);
    let basic_resp = der_seq_vecs(&[tbs_resp, sig_alg, der_tlv(0x03, &sig_bs)]);
    let resp_bytes = der_seq_vecs(&[
        der_tlv(0x06, &[0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x30, 0x01, 0x01]),
        der_tlv(0x04, &basic_resp),
    ]);
    der_seq_vecs(&[vec![0x0A, 0x01, 0x00], der_tlv(0xA0, &resp_bytes)])
}

#[derive(Debug)]
struct RecordingServerVerifier {
    inner: Arc<dyn rustls::client::danger::ServerCertVerifier>,
    captured_ocsp: Arc<Mutex<Option<Vec<u8>>>>,
}

impl rustls::client::danger::ServerCertVerifier for RecordingServerVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp_response: &[u8],
        now: rustls::pki_types::UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        if !ocsp_response.is_empty() {
            *self.captured_ocsp.lock().unwrap() = Some(ocsp_response.to_vec());
        }
        self.inner
            .verify_server_cert(end_entity, intermediates, server_name, ocsp_response, now)
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        self.inner.verify_tls12_signature(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        self.inner.verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        self.inner.supported_verify_schemes()
    }
}

type TlsConnectResult = (
    Vec<CertificateDer<'static>>,
    Option<Vec<u8>>,
    Option<Vec<u8>>,
);

fn rustls_connect_sni(
    addr: SocketAddr,
    root_der: CertificateDer<'static>,
    sni: &str,
    alpn: &[&[u8]],
) -> Result<TlsConnectResult, String> {
    let mut roots = RootCertStore::empty();
    roots.add(root_der).map_err(|e| format!("root add: {e}"))?;
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let inner = rustls::client::WebPkiServerVerifier::builder_with_provider(
        Arc::new(roots),
        Arc::clone(&provider),
    )
    .build()
    .map_err(|e| format!("verifier: {e}"))?;
    let captured_ocsp = Arc::new(Mutex::new(None));
    let verifier = Arc::new(RecordingServerVerifier {
        inner,
        captured_ocsp: Arc::clone(&captured_ocsp),
    });
    let mut cfg = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| format!("proto: {e}"))?
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_no_client_auth();
    cfg.alpn_protocols = alpn.iter().map(|a| a.to_vec()).collect();
    let server_name = ServerName::try_from(sni.to_owned()).map_err(|e| format!("sni: {e}"))?;
    let conn = ClientConnection::new(Arc::new(cfg), server_name).map_err(|e| format!("conn: {e}"))?;
    let tcp = TcpStream::connect_timeout(&addr, Duration::from_secs(3))
        .map_err(|e| format!("tcp: {e}"))?;
    let _ = tcp.set_read_timeout(Some(Duration::from_secs(3)));
    let _ = tcp.set_write_timeout(Some(Duration::from_secs(3)));
    let mut tls = StreamOwned::new(conn, tcp);
    while tls.conn.is_handshaking() {
        tls.conn
            .complete_io(&mut tls.sock)
            .map_err(|e| format!("tls hs: {e}"))?;
    }
    let certs = tls
        .conn
        .peer_certificates()
        .map_or_default(<[CertificateDer<'static>]>::to_vec);
    let ocsp = captured_ocsp.lock().unwrap().clone();
    let neg_alpn = tls.conn.alpn_protocol().map(<[u8]>::to_vec);
    Ok((certs, ocsp, neg_alpn))
}

fn read_full_http_request(stream: &mut TcpStream) -> std::io::Result<(String, String, Vec<u8>)> {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(4)));
    let mut raw = Vec::new();
    let mut buf = [0u8; 4096];
    let head_end = loop {
        if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos;
        }
        let n = stream.read(&mut buf)?;
        if n == 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                "EOF before HTTP headers",
            ));
        }
        raw.extend_from_slice(&buf[..n]);
    };
    let head_str = String::from_utf8_lossy(&raw[..head_end]).into_owned();
    let mut lines = head_str.split("\r\n");
    let first = lines.next().unwrap_or("");
    let mut parts = first.split_whitespace();
    let method = parts.next().unwrap_or("").to_owned();
    let target = parts.next().unwrap_or("").to_owned();
    let mut content_len = 0usize;
    for line in lines {
        if let Some((k, v)) = line.split_once(':')
            && k.trim().eq_ignore_ascii_case("content-length")
        {
            content_len = v.trim().parse().unwrap_or(0);
        }
    }
    let mut body = raw[head_end + 4..].to_vec();
    while body.len() < content_len {
        let n = stream.read(&mut buf)?;
        if n == 0 {
            break;
        }
        body.extend_from_slice(&buf[..n]);
    }
    body.truncate(content_len);
    Ok((method, target, body))
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "unit test covering keygen, CSR, localCa, TLS-ALPN-01, OCSP, and Alidns crypto primitives"
)]
fn cert_crypto_der_csr_jwk_ocsp_and_ari() {
    // 1. Keygen + PKCS#8 PEM roundtrip + JWK thumbprint + JWS + EAB
    for kind in [
        CertKeyType::P256,
        CertKeyType::P384,
        CertKeyType::Ed25519,
        CertKeyType::Rsa2048,
    ] {
        let key = ManagedSigningKey::generate(kind).unwrap();
        let reloaded = ManagedSigningKey::from_pem_str(key.pem_str()).unwrap();
        assert_eq!(
            key.jwk_thumbprint_b64url(),
            reloaded.jwk_thumbprint_b64url(),
            "JWK thumbprint mismatch for {kind:?}"
        );
        let jws = key
            .build_acme_jws(
                "https://acme.example.test/new-order",
                "nonce-1",
                Some("https://acme.example.test/acct/1"),
                Some(r#"{"identifiers":[{"type":"dns","value":"a.test"}]}"#),
            )
            .unwrap();
        let parsed_jws: serde_json::Value = serde_json::from_str(&jws).unwrap();
        assert!(parsed_jws.get("protected").is_some());
        assert!(parsed_jws.get("signature").is_some());

        let csr = build_csr(
            &key,
            &[
                SanEntry::Dns("app.example.test".to_owned()),
                SanEntry::Dns("*.app.example.test".to_owned()),
                SanEntry::Ip(IpAddr::V4(Ipv4Addr::LOCALHOST)),
            ],
        )
        .unwrap();
        assert_eq!(csr[0], 0x30);
    }

    let acc = ManagedSigningKey::generate(CertKeyType::P256).unwrap();
    let eab_mac = Base64UrlUnpadded::encode_string(b"0123456789abcdef0123456789abcdef");
    let eab_json = acc
        .build_eab_jws_json("https://acme.zerossl.com/v2/DV90/newAccount", "kid-1", &eab_mac)
        .unwrap();
    let eab_v: serde_json::Value = serde_json::from_str(&eab_json).unwrap();
    assert!(eab_v.get("protected").is_some() && eab_v.get("signature").is_some());

    // 2. localCa load & leaf signing (DNS + wildcard + IP) + ARI CertID
    let ca_key = ManagedSigningKey::generate(CertKeyType::P256).unwrap();
    let (ca_der, ca_pem) = build_ca_cert_with_key("Stage180 Test CA", &ca_key);
    let validated_ca = validate_and_load_local_ca(&ca_pem, ca_key.pem_str()).unwrap();
    let ocsp_responder = "http://127.0.0.1:9999/ocsp";
    let (leaf_der, _, _, _) = build_leaf_cert_with_aia_ocsp(
        ca_der.as_ref(),
        &ca_key,
        &[
            SanEntry::Dns("service.local.test".to_owned()),
            SanEntry::Dns("*.sub.local.test".to_owned()),
            SanEntry::Ip(IpAddr::V4(Ipv4Addr::LOCALHOST)),
        ],
        Some(ocsp_responder),
        42,
        86_400,
    );
    assert_eq!(extract_ocsp_responder_url(leaf_der.as_ref()).as_deref(), Some(ocsp_responder));
    let (local_ca_leaf_der, _) = sign_local_ca_leaf(
        &validated_ca,
        "dyn.corp.test",
        3600,
        CertKeyType::P256,
        &[SanEntry::Dns("dyn.corp.test".to_owned())],
    )
    .unwrap();
    let ari_id = compute_ari_cert_id(local_ca_leaf_der.as_ref()).expect("ARI certId");
    assert!(ari_id.contains('.'));
    assert!(crate::raw_tls_config::cert_matches_server_name_or_ip(
        local_ca_leaf_der.as_ref(),
        Some("dyn.corp.test"),
        None,
    ));

    // 3. tls-alpn-01 validation cert with critical 1.3.6.1.5.5.7.1.31
    let ka = "token-abc.thumbprint-xyz";
    let (chal_der, _) = build_tls_alpn01_challenge_cert(&SanEntry::Ip(IpAddr::V4(Ipv4Addr::LOCALHOST)), ka).unwrap();
    let (_, chal_parsed) = x509_parser::parse_x509_certificate(chal_der.as_ref()).unwrap();
    let acme_oid = x509_parser::oid_registry::Oid::from(&[1, 3, 6, 1, 5, 5, 7, 1, 31]).unwrap();
    let ext = chal_parsed.get_extension_unique(&acme_oid).unwrap().unwrap();
    assert!(ext.critical);
    let expected_hash = digest::digest(&SHA256, ka.as_bytes());
    let mut expected_val = vec![0x04, 0x20];
    expected_val.extend_from_slice(expected_hash.as_ref());
    assert_eq!(ext.value, expected_val.as_slice());

    // 4. OCSP request + response verify (good, revoked, tampered signature)
    let ocsp_req = build_ocsp_request(leaf_der.as_ref(), ca_der.as_ref()).unwrap();
    assert_eq!(ocsp_req[0], 0x30);
    let now = now_unix_secs();
    let good_der = build_signed_ocsp_response(
        leaf_der.as_ref(),
        ca_der.as_ref(),
        &ca_key,
        MockOcspCertStatus::Good,
        now.saturating_sub(30),
        Some(now + 3600),
    );
    let verified = verify_ocsp_response(&good_der, leaf_der.as_ref(), ca_der.as_ref(), now).unwrap();
    assert_eq!(verified.next_update_unix, Some(now + 3600));

    let revoked_der = build_signed_ocsp_response(
        leaf_der.as_ref(),
        ca_der.as_ref(),
        &ca_key,
        MockOcspCertStatus::Revoked,
        now.saturating_sub(30),
        Some(now + 3600),
    );
    assert!(verify_ocsp_response(&revoked_der, leaf_der.as_ref(), ca_der.as_ref(), now).is_err());

    let mut tampered = good_der.clone();
    let last = tampered.len() - 1;
    tampered[last] ^= 0xFF;
    assert!(verify_ocsp_response(&tampered, leaf_der.as_ref(), ca_der.as_ref(), now).is_err());

    // 5. Alidns HMAC-SHA1 deterministic vector
    let sig1 = alidns_sign_query("testsecret", &[("Action", "AddDomainRecord"), ("DomainName", "example.com")]);
    let sig2 = alidns_sign_query("testsecret", &[("DomainName", "example.com"), ("Action", "AddDomainRecord")]);
    assert_eq!(sig1, sig2);
    assert_ne!(sig1, "");

    // 6. DomainPatternPlan check
    let pat = DomainPatternPlan::WildcardSuffix("corp.test".to_owned());
    assert_eq!(pat.as_pattern_string(), "*.corp.test");
}

#[cfg(feature = "experimental-vless-raw-async")]
#[test]
#[allow(
    clippy::too_many_lines,
    reason = "end-to-end multi-cert SNI selection and live OCSP stapling integration test"
)]
fn multi_cert_sni_selection_and_live_ocsp_stapling() {
    let tmp = TempDirGuard(temp_dir("ocsp-multi"));
    let ca_key = ManagedSigningKey::generate(CertKeyType::P256).unwrap();
    let (ca_der, ca_pem) = build_ca_cert_with_key("MultiCert OCSP Root", &ca_key);

    // Spawn mock local OCSP HTTP responder
    let ocsp_listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let ocsp_port = ocsp_listener.local_addr().unwrap().port();
    let ocsp_url = format!("http://127.0.0.1:{ocsp_port}/ocsp");

    let (alpha_der, _, alpha_chain_pem, alpha_key_pem) = build_leaf_cert_with_aia_ocsp(
        ca_der.as_ref(),
        &ca_key,
        &[SanEntry::Dns("alpha.example.test".to_owned())],
        Some(&ocsp_url),
        101,
        86_400,
    );
    let (wild_der, _, wild_chain_pem, wild_key_pem) = build_leaf_cert_with_aia_ocsp(
        ca_der.as_ref(),
        &ca_key,
        &[SanEntry::Dns("*.wild.example.test".to_owned())],
        None,
        102,
        86_400,
    );
    let now = now_unix_secs();
    let expected_ocsp_der = build_signed_ocsp_response(
        alpha_der.as_ref(),
        ca_der.as_ref(),
        &ca_key,
        MockOcspCertStatus::Good,
        now.saturating_sub(15),
        Some(now + 3600),
    );
    let expected_ocsp_clone = expected_ocsp_der.clone();
    let ocsp_hits = Arc::new(AtomicUsize::new(0));
    let ocsp_hits_srv = Arc::clone(&ocsp_hits);
    let stop_ocsp = Arc::new(AtomicBool::new(false));
    let stop_ocsp_srv = Arc::clone(&stop_ocsp);
    let _ = ocsp_listener.set_nonblocking(true);
    let ocsp_thread = thread::spawn(move || {
        while !stop_ocsp_srv.load(Ordering::Acquire) {
            match ocsp_listener.accept() {
                Ok((mut conn, _)) => {
                    let _ = conn.set_nonblocking(false);
                    let _ = read_full_http_request(&mut conn);
                    ocsp_hits_srv.fetch_add(1, Ordering::AcqRel);
                    let hdr = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/ocsp-response\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        expected_ocsp_clone.len()
                    );
                    let _ = conn.write_all(hdr.as_bytes());
                    let _ = conn.write_all(&expected_ocsp_clone);
                    let _ = conn.flush();
                }
                Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(20));
                }
                Err(_) => break,
            }
        }
    });

    let wild_cert_path = tmp.0.join("wild.crt");
    let wild_key_path = tmp.0.join("wild.key");
    std::fs::write(&wild_cert_path, &wild_chain_pem).unwrap();
    std::fs::write(&wild_key_path, &wild_key_pem).unwrap();

    let socks_port = free_v4_port();
    let cfg = format!(
        r#"{{
          "general": {{ "schema": {{ "major": 1, "minor": 0 }}, "trust": {{ "caCerts": [{ca_pem_json}] }} }},
          "certificates": [
            {{
              "tag": "wild-static",
              "type": "static",
              "settings": {{
                "certFile": {wc},
                "keyFile": {wk}
              }}
            }}
          ],
          "inbound": [{{
            "tag": "tls-socks",
            "protocol": "socks",
            "listen": {{ "address": "127.0.0.1", "port": {socks_port} }},
            "settings": {{ "udpRelay": false }},
            "security": {{
              "type": "tls",
              "settings": {{
                "rejectUnknownSni": true,
                "certificates": [
                  {{
                    "cert": {ac},
                    "key": {ak},
                    "ocspStapling": true
                  }},
                  {{ "provider": "wild-static" }}
                ]
              }}
            }}
          }}],
          "outbound": [{{ "tag": "direct", "protocol": "direct" }}],
          "route": {{ "final": "direct" }}
        }}"#,
        ca_pem_json = serde_json::to_string(&ca_pem).unwrap(),
        wc = json_escape_path(&wild_cert_path),
        wk = json_escape_path(&wild_key_path),
        ac = serde_json::to_string(&alpha_chain_pem).unwrap(),
        ak = serde_json::to_string(&alpha_key_pem).unwrap(),
    );

    let core = start_native_core(&cfg, &tmp.0);
    let addr = SocketAddr::from((Ipv4Addr::LOCALHOST, socks_port));

    // Wait for background OCSP worker to fetch and attach the stapled response
    let deadline = Instant::now() + Duration::from_secs(6);
    let mut got_ocsp = false;
    while Instant::now() < deadline {
        if ocsp_hits.load(Ordering::Acquire) > 0
            && let Ok((certs, ocsp, _)) =
                rustls_connect_sni(addr, ca_der.clone(), "alpha.example.test", &[])
        {
            assert_eq!(certs[0].as_ref(), alpha_der.as_ref());
            if ocsp.as_deref() == Some(expected_ocsp_der.as_slice()) {
                got_ocsp = true;
                break;
            }
        }
        thread::sleep(Duration::from_millis(50));
    }
    assert!(got_ocsp, "expected stapled OCSP DER from server");

    // Second cert selected by wildcard SNI
    let (wild_certs, _, _) =
        rustls_connect_sni(addr, ca_der.clone(), "api.wild.example.test", &[]).unwrap();
    assert_eq!(wild_certs[0].as_ref(), wild_der.as_ref());

    // Unknown SNI rejected because rejectUnknownSni: true
    assert!(
        rustls_connect_sni(addr, ca_der, "unknown.example.test", &[]).is_err(),
        "rejectUnknownSni should reject unmatched SNI"
    );

    drop(core.shutdown());
    stop_ocsp.store(true, Ordering::Release);
    let _ = ocsp_thread.join();
}

#[cfg(feature = "experimental-vless-raw-async")]
#[test]
fn local_ca_on_demand_minting_dos_guards_and_hot_reload() {
    let tmp = TempDirGuard(temp_dir("local-ca"));
    let ca1_key = ManagedSigningKey::generate(CertKeyType::P256).unwrap();
    let (ca1_der, ca1_pem) = build_ca_cert_with_key("Corp Local CA v1", &ca1_key);
    let ca_cert_path = tmp.0.join("local-ca.crt");
    let ca_key_path = tmp.0.join("local-ca.key");
    std::fs::write(&ca_cert_path, &ca1_pem).unwrap();
    std::fs::write(&ca_key_path, ca1_key.pem_str()).unwrap();

    let socks_port = free_v4_port();
    let cfg = format!(
        r#"{{
          "general": {{ "schema": {{ "major": 1, "minor": 0 }} }},
          "certificates": [
            {{
              "tag": "corp-ca",
              "type": "localCa",
              "settings": {{
                "caCertFile": {cf},
                "caKeyFile": {kf},
                "includeCaInChain": true,
                "validitySecs": 7200,
                "allowedDomains": ["*.corp.test", "exact.corp.test"],
                "maxCachedCerts": 2,
                "autoReload": true
              }}
            }}
          ],
          "inbound": [{{
            "tag": "localca-socks",
            "protocol": "socks",
            "listen": {{ "address": "127.0.0.1", "port": {socks_port} }},
            "settings": {{ "udpRelay": false }},
            "security": {{
              "type": "tls",
              "settings": {{
                "rejectUnknownSni": true,
                "certificates": [{{ "provider": "corp-ca" }}]
              }}
            }}
          }}],
          "outbound": [{{ "tag": "direct", "protocol": "direct" }}],
          "route": {{ "final": "direct" }}
        }}"#,
        cf = json_escape_path(&ca_cert_path),
        kf = json_escape_path(&ca_key_path),
    );

    let core = start_native_core(&cfg, &tmp.0);
    let addr = SocketAddr::from((Ipv4Addr::LOCALHOST, socks_port));

    // Mint + LRU cache hit
    let (c1, _, _) = rustls_connect_sni(addr, ca1_der.clone(), "a.corp.test", &[]).unwrap();
    let (c1_hit, _, _) = rustls_connect_sni(addr, ca1_der.clone(), "a.corp.test", &[]).unwrap();
    assert_eq!(c1[0].as_ref(), c1_hit[0].as_ref(), "LRU cache hit should reuse leaf cert");
    assert_eq!(c1.len(), 2, "includeCaInChain: true should send leaf + CA");

    // Evict `a.corp.test` by filling capacity=2 with two more distinct domains
    let _ = rustls_connect_sni(addr, ca1_der.clone(), "b.corp.test", &[]).unwrap();
    let _ = rustls_connect_sni(addr, ca1_der.clone(), "exact.corp.test", &[]).unwrap();
    let (c1_after_evict, _, _) =
        rustls_connect_sni(addr, ca1_der.clone(), "a.corp.test", &[]).unwrap();
    assert_ne!(
        c1[0].as_ref(),
        c1_after_evict[0].as_ref(),
        "LRU eviction should mint a fresh leaf for evicted SNI"
    );

    // Disallowed SNI rejected without signing
    assert!(
        rustls_connect_sni(addr, ca1_der.clone(), "evil.other.test", &[]).is_err(),
        "disallowed domain must be rejected by localCa"
    );

    // Rotate CA on disk & trigger reload_now -> flushes cached leafs and signs with CA v2
    let ca2_key = ManagedSigningKey::generate(CertKeyType::P256).unwrap();
    let (ca2_der, ca2_pem) = build_ca_cert_with_key("Corp Local CA v2", &ca2_key);
    std::fs::write(&ca_cert_path, &ca2_pem).unwrap();
    std::fs::write(&ca_key_path, ca2_key.pem_str()).unwrap();
    let snap = core
        .reload_live_resources_now()
        .expect("live reload registry");
    assert_eq!(snap.reload_successes, 1, "expected WatchedLocalCa reload_now success: {snap:?}");

    // Wait briefly / retry until new cert is observed (actually immediate because cache cleared!)
    let (c2, _, _) = rustls_connect_sni(addr, ca2_der.clone(), "a.corp.test", &[]).unwrap();
    assert_ne!(c2[0].as_ref(), c1_after_evict[0].as_ref());
    assert!(rustls_connect_sni(addr, ca1_der, "b.corp.test", &[]).is_err());

    drop(core.shutdown());
}

#[cfg(feature = "experimental-vless-raw-async")]
#[test]
#[allow(
    clippy::too_many_lines,
    reason = "end-to-end Cloudflare Origin CA issuance and warm-cache restart test via detour"
)]
fn cloudflare_origin_ca_issuance_and_warm_cache_via_detour() {
    let tmp = TempDirGuard(temp_dir("cf-origin"));
    let cf_data_dir = tmp.0.join("cf-data");
    std::fs::create_dir_all(&cf_data_dir).unwrap();

    let mock_ca_key = ManagedSigningKey::generate(CertKeyType::P256).unwrap();
    let (mock_ca_der, mock_ca_pem) = build_ca_cert_with_key("Mock Cloudflare Root", &mock_ca_key);
    let (_, _, mock_api_chain_pem, mock_api_key_pem) = build_leaf_cert_with_aia_ocsp(
        mock_ca_der.as_ref(),
        &mock_ca_key,
        &[SanEntry::Dns("api.cloudflare.com".to_owned())],
        None,
        201,
        86_400,
    );
    let (issued_leaf_der, _, issued_chain_pem, _) = build_leaf_cert_with_aia_ocsp(
        mock_ca_der.as_ref(),
        &mock_ca_key,
        &[SanEntry::Dns("origin.cf.test".to_owned())],
        None,
        202,
        365 * 86_400,
    );

    let api_hits = Arc::new(AtomicUsize::new(0));
    let api_hits_srv = Arc::clone(&api_hits);
    let seen_csr_pub = Arc::new(Mutex::new(Option::<Vec<u8>>::None));
    let seen_csr_srv = Arc::clone(&seen_csr_pub);
    let seen_bearer_ok = Arc::new(AtomicBool::new(false));
    let seen_bearer_srv = Arc::clone(&seen_bearer_ok);

    // Local mock SOCKS5 server that terminates SOCKS5 CONNECT api.cloudflare.com:443 with TLS API mock
    let proxy_listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let proxy_port = proxy_listener.local_addr().unwrap().port();
    let stop_srv = Arc::new(AtomicBool::new(false));
    let stop_srv_clone = Arc::clone(&stop_srv);
    let _ = proxy_listener.set_nonblocking(true);

    let api_certs: Vec<CertificateDer<'static>> =
        crate::raw_tls_config::certificates(mock_api_chain_pem.as_bytes(), 8).unwrap();
    let api_key =
        rustls::pki_types::PrivateKeyDer::from_pem_slice(mock_api_key_pem.as_bytes()).unwrap();
    let api_tls_cfg = Arc::new(
        rustls::ServerConfig::builder_with_provider(Arc::new(
            rustls::crypto::aws_lc_rs::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(api_certs, api_key)
        .unwrap(),
    );

    // Build mock CA capable of signing the CSR's public key into an Origin CA cert
    let mock_ca_der_srv = mock_ca_der.clone();
    let mock_ca_key_srv = mock_ca_key.clone();
    let _ = issued_leaf_der;
    let _ = issued_chain_pem;

    let proxy_thread = thread::spawn(move || {
        while !stop_srv_clone.load(Ordering::Acquire) {
            match proxy_listener.accept() {
                Ok((mut s, _)) => {
                    let tls_cfg = Arc::clone(&api_tls_cfg);
                    let hits = Arc::clone(&api_hits_srv);
                    let seen_csr = Arc::clone(&seen_csr_srv);
                    let bearer_ok = Arc::clone(&seen_bearer_srv);
                    let ca_d = mock_ca_der_srv.clone();
                    let ca_k = mock_ca_key_srv.clone();
                    thread::spawn(move || {
                        let _ = s.set_nonblocking(false);
                        let _ = s.set_read_timeout(Some(Duration::from_secs(4)));
                        // SOCKS5 greeting
                        let mut greet = [0u8; 3];
                        if s.read_exact(&mut greet).is_err() || greet[0] != 0x05 {
                            return;
                        }
                        let _ = s.write_all(&[0x05, 0x00]);
                        // SOCKS5 CONNECT domain
                        let mut hdr = [0u8; 5];
                        if s.read_exact(&mut hdr).is_err() {
                            return;
                        }
                        let mut rest = vec![0u8; usize::from(hdr[4]) + 2];
                        if s.read_exact(&mut rest).is_err() {
                            return;
                        }
                        let _ = s.write_all(&[0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0]);

                        let mut tls_conn = rustls::ServerConnection::new(tls_cfg).unwrap();
                        let mut tls = rustls::Stream::new(&mut tls_conn, &mut s);
                        // Read HTTP request
                        let mut raw = Vec::new();
                        let mut buf = [0u8; 4096];
                        let head_end = loop {
                            if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
                                break pos;
                            }
                            match tls.read(&mut buf) {
                                Ok(0) | Err(_) => return,
                                Ok(n) => raw.extend_from_slice(&buf[..n]),
                            }
                        };
                        let head_str = String::from_utf8_lossy(&raw[..head_end]).into_owned();
                        if head_str.contains("Authorization: Bearer cf-secret-tok-180") {
                            bearer_ok.store(true, Ordering::Release);
                        }
                        let content_len: usize = head_str
                            .lines()
                            .find_map(|l| {
                                let (k, v) = l.split_once(':')?;
                                k.trim().eq_ignore_ascii_case("content-length").then(|| v.trim().parse().ok())?
                            })
                            .unwrap_or(0);
                        let mut body = raw[head_end + 4..].to_vec();
                        while body.len() < content_len {
                            match tls.read(&mut buf) {
                                Ok(0) | Err(_) => break,
                                Ok(n) => body.extend_from_slice(&buf[..n]),
                            }
                        }
                        body.truncate(content_len);
                        let req_json: serde_json::Value = serde_json::from_slice(&body).unwrap();
                        let csr_pem = req_json["csr"].as_str().unwrap();
                        let csr_b64: String = csr_pem
                            .lines()
                            .filter(|l| !l.starts_with("-----"))
                            .collect();
                        let csr_der = Base64::decode_vec(&csr_b64).unwrap();
                        // Extract SPKI from CSR: CertificationRequest.certificationRequestInfo.subjectPKInfo
                        let mut r = DerReader::new(&csr_der);
                        let seq = r.expect_tag(0x30).unwrap();
                        let mut sq = DerReader::new(seq);
                        let info = sq.expect_tag(0x30).unwrap();
                        let mut ir = DerReader::new(info);
                        let _ver = ir.read_tlv().unwrap();
                        let _subj = ir.read_tlv().unwrap();
                        let (_, spki_raw, _) = ir.read_tlv_with_raw().unwrap();
                        *seen_csr.lock().unwrap() = Some(spki_raw.to_vec());

                        // Sign certificate with the CSR's public key!
                        let cert_pem = sign_spki_cert_with_ca(
                            ca_d.as_ref(),
                            &ca_k,
                            spki_raw,
                            "origin.cf.test",
                            999,
                            365 * 86_400,
                        );
                        hits.fetch_add(1, Ordering::AcqRel);
                        let resp_json = serde_json::json!({
                            "success": true,
                            "errors": [],
                            "result": {
                                "id": "cf-cert-180",
                                "certificate": cert_pem,
                                "expires_on": "2027-11-27 12:00:00 +0000 UTC"
                            }
                        })
                        .to_string();
                        let http_resp = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                            resp_json.len(),
                            resp_json
                        );
                        let _ = tls.write_all(http_resp.as_bytes());
                        let _ = tls.flush();
                    });
                }
                Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(20));
                }
                Err(_) => break,
            }
        }
    });

    let inbound_port = free_v4_port();
    let cfg = format!(
        r#"{{
          "general": {{ "schema": {{ "major": 1, "minor": 0 }}, "trust": {{ "caCerts": [{ca_pem_json}] }} }},
          "certificates": [
            {{
              "tag": "cf-origin",
              "type": "cloudflareOriginCa",
              "settings": {{
                "domains": ["origin.cf.test"],
                "apiToken": "cf-secret-tok-180",
                "keyType": "p256",
                "validityDays": 365,
                "dataDir": {data_dir},
                "detour": "socks-out"
              }}
            }}
          ],
          "inbound": [{{
            "tag": "cf-in",
            "protocol": "socks",
            "listen": {{ "address": "127.0.0.1", "port": {inbound_port} }},
            "settings": {{ "udpRelay": false }},
            "security": {{
              "type": "tls",
              "settings": {{
                "rejectUnknownSni": true,
                "certificates": [{{ "provider": "cf-origin" }}]
              }}
            }}
          }}],
          "outbound": [
            {{ "tag": "direct", "protocol": "direct" }},
            {{
              "tag": "socks-out",
              "protocol": "socks",
              "server": {{ "address": "127.0.0.1", "port": {proxy_port} }}
            }}
          ],
          "route": {{ "final": "direct" }}
        }}"#,
        ca_pem_json = serde_json::to_string(&mock_ca_pem).unwrap(),
        data_dir = json_escape_path(&cf_data_dir),
    );

    let core1 = start_native_core(&cfg, &tmp.0);
    let addr1 = SocketAddr::from((Ipv4Addr::LOCALHOST, inbound_port));
    let deadline = Instant::now() + Duration::from_secs(8);
    let mut issued_cert_der = None;
    while Instant::now() < deadline {
        if let Ok((certs, _, _)) =
            rustls_connect_sni(addr1, mock_ca_der.clone(), "origin.cf.test", &[])
        {
            issued_cert_der = Some(certs[0].as_ref().to_vec());
            break;
        }
        thread::sleep(Duration::from_millis(50));
    }
    let first_leaf = issued_cert_der.expect("Cloudflare Origin CA cert should become active");
    assert_eq!(api_hits.load(Ordering::Acquire), 1);
    assert!(seen_bearer_ok.load(Ordering::Acquire));
    assert!(seen_csr_pub.lock().unwrap().is_some());
    assert!(cf_data_dir.join("cert.pem").is_file());
    assert!(cf_data_dir.join("cert.key").is_file());
    assert!(cf_data_dir.join("cert.meta.json").is_file());
    drop(core1.shutdown());

    // Tear down mock proxy & restart Core against the same dataDir -> must serve warm cache with 0 API hits
    stop_srv.store(true, Ordering::Release);
    let _ = proxy_thread.join();

    let inbound_port2 = free_v4_port();
    let cfg2 = cfg.replace(&inbound_port.to_string(), &inbound_port2.to_string());
    let core2 = start_native_core(&cfg2, &tmp.0);
    let addr2 = SocketAddr::from((Ipv4Addr::LOCALHOST, inbound_port2));
    let (warm_certs, _, _) =
        rustls_connect_sni(addr2, mock_ca_der, "origin.cf.test", &[]).unwrap();
    assert_eq!(warm_certs[0].as_ref(), first_leaf.as_slice());
    assert_eq!(api_hits.load(Ordering::Acquire), 1);
    drop(core2.shutdown());
}

fn sign_spki_cert_with_ca(
    ca_der: &[u8],
    ca_key: &ManagedSigningKey,
    spki_der: &[u8],
    dns_san: &str,
    serial_num: u64,
    validity_secs: u64,
) -> String {
    let (_, ca_parsed) = x509_parser::parse_x509_certificate(ca_der).unwrap();
    let ca_ski = digest::digest(
        &SHA1_FOR_LEGACY_USE_ONLY,
        ca_parsed.tbs_certificate.subject_pki.subject_public_key.data.as_ref(),
    )
    .as_ref()
    .to_vec();
    let now = now_unix_secs();
    let validity = der_seq_vecs(&[
        der_tlv(0x18, format_asn1_gen_time(now.saturating_sub(60)).as_bytes()),
        der_tlv(0x18, format_asn1_gen_time(now + validity_secs).as_bytes()),
    ]);
    let subject = der_seq_vecs(&[der_tlv(
        0x31,
        &der_seq_vecs(&[
            der_tlv(0x06, &[0x55, 0x04, 0x03]),
            der_tlv(0x0C, dns_san.as_bytes()),
        ]),
    )]);
    let san_val = if let Ok(ip) = dns_san.parse::<IpAddr>() {
        match ip {
            IpAddr::V4(v4) => der_tlv(0x87, &v4.octets()),
            IpAddr::V6(v6) => der_tlv(0x87, &v6.octets()),
        }
    } else {
        der_tlv(0x82, dns_san.as_bytes())
    };
    let bc_ext = der_seq_vecs(&[
        der_tlv(0x06, &[0x55, 0x1D, 0x13]),
        vec![0x01, 0x01, 0xFF],
        der_tlv(0x04, &der_seq_vecs(&[])),
    ]);
    let aki_ext = der_seq_vecs(&[
        der_tlv(0x06, &[0x55, 0x1D, 0x23]),
        der_tlv(0x04, &der_seq_vecs(&[der_tlv(0x80, &ca_ski)])),
    ]);
    let san_ext = der_seq_vecs(&[
        der_tlv(0x06, &[0x55, 0x1D, 0x11]),
        der_tlv(0x04, &der_seq_vecs(&[san_val])),
    ]);
    let exts = der_tlv(0xA3, &der_seq_vecs(&[bc_ext, aki_ext, san_ext]));
    let sig_alg = ca_key.x509_sig_alg_der();
    let tbs = der_seq_vecs(&[
        der_tlv(0xA0, &der_integer_unsigned(&[2])),
        der_integer_unsigned(&serial_num.to_be_bytes()),
        sig_alg.clone(),
        ca_parsed.tbs_certificate.subject.as_raw().to_vec(),
        validity,
        subject,
        spki_der.to_vec(),
        exts,
    ]);
    let sig = ca_key.sign_x509(&tbs).unwrap();
    let mut bs = Vec::with_capacity(1 + sig.len());
    bs.push(0);
    bs.extend_from_slice(&sig);
    let leaf_der = der_seq_vecs(&[tbs, sig_alg, der_tlv(0x03, &bs)]);
    format!("{}{}", pem_encode("CERTIFICATE", &leaf_der), pem_encode("CERTIFICATE", ca_der))
}

#[cfg(feature = "experimental-vless-raw-async")]
#[test]
#[allow(
    clippy::too_many_lines,
    reason = "end-to-end ACME HTTP-01, IP TLS-ALPN-01 via sniRouter, ARI, and 409 alreadyReplaced test"
)]
fn acme_http01_tls_alpn01_ip_sni_router_ari_and_already_replaced() {
    use std::fmt::Write as _;

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum AlreadyReplacedState {
        Initial,
        Returned409,
        RetriedWithoutReplaces,
    }

    struct MockAcmeState {
        nonce_seq: u64,
        order_seq: u64,
        http01_verified: bool,
        alpn01_ip_verified: bool,
        already_replaced: AlreadyReplacedState,
        cert1_pem: Option<String>,
        cert2_pem: Option<String>,
        orders: std::collections::HashMap<String, (String, String, String)>, // oid -> (ident, tok, spki_pem_or_cert)
        certs_by_id: std::collections::HashMap<String, String>,
    }

    // Verify L06-05 TlsAlpn01Coordinator mutex serialization
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    rt.block_on(async {
        let coord = Arc::new(TlsAlpn01Coordinator::default());
        let in_cs = Arc::new(AtomicUsize::new(0));
        let max_in_cs = Arc::new(AtomicUsize::new(0));
        let m1 = coord.mutex_for("inplace", "app.acme.test");
        let m2 = coord.mutex_for("inplace", "app.acme.test");
        let c1 = Arc::clone(&in_cs);
        let mx1 = Arc::clone(&max_in_cs);
        let t1 = tokio::spawn(async move {
            let _g = m1.lock().await;
            let cur = c1.fetch_add(1, Ordering::AcqRel) + 1;
            mx1.fetch_max(cur, Ordering::AcqRel);
            tokio::time::sleep(Duration::from_millis(30)).await;
            c1.fetch_sub(1, Ordering::AcqRel);
        });
        let c2 = Arc::clone(&in_cs);
        let mx2 = Arc::clone(&max_in_cs);
        let t2 = tokio::spawn(async move {
            let _g = m2.lock().await;
            let cur = c2.fetch_add(1, Ordering::AcqRel) + 1;
            mx2.fetch_max(cur, Ordering::AcqRel);
            tokio::time::sleep(Duration::from_millis(10)).await;
            c2.fetch_sub(1, Ordering::AcqRel);
        });
        let _ = tokio::join!(t1, t2);
        assert_eq!(max_in_cs.load(Ordering::Acquire), 1, "L06-05 mutex must serialize identical slots");
    });

    let tmp = TempDirGuard(temp_dir("acme-dual"));
    let http01_dir = tmp.0.join("http01-data");
    let alpn01_dir = tmp.0.join("alpn01-data");
    std::fs::create_dir_all(&http01_dir).unwrap();
    std::fs::create_dir_all(&alpn01_dir).unwrap();

    let acme_ca_key = ManagedSigningKey::generate(CertKeyType::P256).unwrap();
    let (acme_ca_der, _acme_ca_pem) = build_ca_cert_with_key("Mock ACME v2 Root", &acme_ca_key);

    let acme_listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let acme_port = acme_listener.local_addr().unwrap().port();
    let http01_port = free_v4_port();
    let sni_port = free_v4_port();

    let state = Arc::new(Mutex::new(MockAcmeState {
        nonce_seq: 1,
        order_seq: 0,
        http01_verified: false,
        alpn01_ip_verified: false,
        already_replaced: AlreadyReplacedState::Initial,
        cert1_pem: None,
        cert2_pem: None,
        orders: std::collections::HashMap::new(),
        certs_by_id: std::collections::HashMap::new(),
    }));
    let stop_acme = Arc::new(AtomicBool::new(false));
    let stop_acme_srv = Arc::clone(&stop_acme);
    let state_srv = Arc::clone(&state);
    let acme_ca_der_srv = acme_ca_der.clone();
    let acme_ca_key_srv = acme_ca_key.clone();
    let _ = acme_listener.set_nonblocking(true);

    let acme_thread = thread::spawn(move || {
        while !stop_acme_srv.load(Ordering::Acquire) {
            match acme_listener.accept() {
                Ok((mut s, _)) => {
                    let st = Arc::clone(&state_srv);
                    let ca_d = acme_ca_der_srv.clone();
                    let ca_k = acme_ca_key_srv.clone();
                    thread::spawn(move || {
                        let _ = s.set_nonblocking(false);
                        let Ok((method, target, body)) = read_full_http_request(&mut s) else {
                            return;
                        };
                        let mut g = st.lock().unwrap();
                        let nonce = format!("n-{}", g.nonce_seq);
                        g.nonce_seq += 1;
                        let base = format!("http://127.0.0.1:{acme_port}");
                        let mut extra_hdr = format!("Replay-Nonce: {nonce}\r\n");

                        let (code, resp_ct, resp_body) = if method == "GET" && target == "/dir" {
                            let j = serde_json::json!({
                                "newNonce": format!("{base}/new-nonce"),
                                "newAccount": format!("{base}/new-acct"),
                                "newOrder": format!("{base}/new-order"),
                                "renewalInfo": format!("{base}/ari")
                            })
                            .to_string();
                            ("200 OK", "application/json", j.into_bytes())
                        } else if method == "HEAD" && target == "/new-nonce" {
                            ("200 OK", "text/plain", Vec::new())
                        } else if method == "POST" && target == "/new-acct" {
                            let _ = write!(extra_hdr, "Location: {base}/acct/1\r\n");
                            ("201 Created", "application/json", r#"{"status":"valid"}"#.as_bytes().to_vec())
                        } else if method == "POST" && target == "/new-order" {
                            let jws: serde_json::Value = serde_json::from_slice(&body).unwrap();
                            let p_b64 = jws["payload"].as_str().unwrap();
                            let p_bytes = Base64UrlUnpadded::decode_vec(p_b64).unwrap();
                            let req: serde_json::Value = serde_json::from_slice(&p_bytes).unwrap();
                            let ident_val = req["identifiers"][0]["value"].as_str().unwrap().to_owned();
                            let ident_type = req["identifiers"][0]["type"].as_str().unwrap().to_owned();
                            let has_replaces = req.get("replaces").is_some();
                            if ident_type == "dns"
                                && ident_val == "http01.acme.test"
                                && has_replaces
                                && g.already_replaced == AlreadyReplacedState::Initial
                            {
                                g.already_replaced = AlreadyReplacedState::Returned409;
                                drop(g);
                                let err_body = serde_json::json!({
                                    "type": "urn:ietf:params:acme:error:alreadyReplaced",
                                    "detail": "stale replaces certId"
                                })
                                .to_string();
                                let hdr = format!(
                                    "HTTP/1.1 409 Conflict\r\n{extra_hdr}Content-Type: application/problem+json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                                    err_body.len()
                                );
                                let _ = s.write_all(hdr.as_bytes());
                                let _ = s.write_all(err_body.as_bytes());
                                return;
                            }
                            if ident_type == "dns"
                                && ident_val == "http01.acme.test"
                                && g.already_replaced == AlreadyReplacedState::Returned409
                                && !has_replaces
                            {
                                g.already_replaced = AlreadyReplacedState::RetriedWithoutReplaces;
                            }
                            g.order_seq += 1;
                            let oid = g.order_seq.to_string();
                            let tok = format!("tok-{oid}");
                            g.orders.insert(oid.clone(), (format!("{ident_type}:{ident_val}"), tok, String::new()));
                            let _ = write!(extra_hdr, "Location: {base}/order/{oid}\r\n");
                            let resp = serde_json::json!({
                                "status": "pending",
                                "authorizations": [format!("{base}/authz/{oid}")],
                                "finalize": format!("{base}/finalize/{oid}")
                            })
                            .to_string();
                            ("201 Created", "application/json", resp.into_bytes())
                        } else if let Some(oid) = target.strip_prefix("/authz/") {
                            let (ident, tok, status_str) = g.orders.get(oid).unwrap().clone();
                            let (itype, ival) = ident.split_once(':').unwrap();
                            let ctype = if itype == "ip" { "tls-alpn-01" } else { "http-01" };
                            let valid = status_str == "VALID";
                            let resp = serde_json::json!({
                                "status": if valid { "valid" } else { "pending" },
                                "identifier": { "type": itype, "value": ival },
                                "challenges": [{ "type": ctype, "url": format!("{base}/chall/{oid}"), "token": tok, "status": if valid { "valid" } else { "pending" } }]
                            })
                            .to_string();
                            ("200 OK", "application/json", resp.into_bytes())
                        } else if let Some(oid) = target.strip_prefix("/chall/") {
                            let (ident, tok, _) = g.orders.get(oid).unwrap().clone();
                            drop(g);
                            let ok = if ident == "ip:127.0.0.1" {
                                // Connect via TLS-ALPN-01 over sniRouter to 127.0.0.1:sni_port with SNI=1.0.0.127.in-addr.arpa!
                                let mut roots = RootCertStore::empty();
                                roots.add(ca_d.clone()).unwrap();
                                // Challenge cert is self-signed RFC 8737 cert: connect and verify presented cert has critical 1.3.6.1.5.5.7.1.31!
                                inspect_alpn01_cert(
                                    SocketAddr::from((Ipv4Addr::LOCALHOST, sni_port)),
                                    "1.0.0.127.in-addr.arpa",
                                    &tok,
                                )
                            } else {
                                let chal_host = ident.split_once(':').map_or("127.0.0.1", |(_, v)| v);
                                let mut stream = TcpStream::connect_timeout(
                                    &SocketAddr::from((Ipv4Addr::LOCALHOST, http01_port)),
                                    Duration::from_secs(3),
                                )
                                .unwrap();
                                let req = format!("GET /.well-known/acme-challenge/{tok} HTTP/1.1\r\nHost: {chal_host}:{http01_port}\r\nConnection: close\r\n\r\n");
                                let _ = stream.write_all(req.as_bytes());
                                let _ = stream.flush();
                                let mut buf = String::new();
                                let _ = stream.read_to_string(&mut buf);
                                buf.contains("200 OK") && buf.contains(&format!("{tok}."))
                            };
                            let mut g = st.lock().unwrap();
                            if ok {
                                if ident == "ip:127.0.0.1" {
                                    g.alpn01_ip_verified = true;
                                } else {
                                    g.http01_verified = true;
                                }
                                g.orders.get_mut(oid).unwrap().2 = "VALID".to_owned();
                            }
                            ("200 OK", "application/json", r#"{"status":"valid"}"#.as_bytes().to_vec())
                        } else if let Some(oid) = target.strip_prefix("/finalize/") {
                            let jws: serde_json::Value = serde_json::from_slice(&body).unwrap();
                            let p_b64 = jws["payload"].as_str().unwrap();
                            let p_bytes = Base64UrlUnpadded::decode_vec(p_b64).unwrap();
                            let req: serde_json::Value = serde_json::from_slice(&p_bytes).unwrap();
                            let csr_der = Base64UrlUnpadded::decode_vec(req["csr"].as_str().unwrap()).unwrap();
                            let mut r = DerReader::new(&csr_der);
                            let seq = r.expect_tag(0x30).unwrap();
                            let mut sq = DerReader::new(seq);
                            let info = sq.expect_tag(0x30).unwrap();
                            let mut ir = DerReader::new(info);
                            let _ = ir.read_tlv().unwrap();
                            let _ = ir.read_tlv().unwrap();
                            let (_, spki_raw, _) = ir.read_tlv_with_raw().unwrap();
                            let ident = g.orders.get(oid).unwrap().0.clone();
                            let (_, ival) = ident.split_once(':').unwrap();
                            let serial: u64 = 500 + oid.parse::<u64>().unwrap_or(1);
                            let pem = sign_spki_cert_with_ca(ca_d.as_ref(), &ca_k, spki_raw, ival, serial, 86_400);
                            g.certs_by_id.insert(oid.to_owned(), pem.clone());
                            if ival == "http01.acme.test" {
                                if g.cert1_pem.is_none() {
                                    g.cert1_pem = Some(pem);
                                } else {
                                    g.cert2_pem = Some(pem);
                                }
                            }
                            let resp = serde_json::json!({
                                "status": "valid",
                                "certificate": format!("{base}/cert/{oid}")
                            })
                            .to_string();
                            ("200 OK", "application/json", resp.into_bytes())
                        } else if let Some(oid) = target.strip_prefix("/order/") {
                            let has_cert = g.certs_by_id.contains_key(oid);
                            let resp = if has_cert {
                                serde_json::json!({ "status": "valid", "certificate": format!("{base}/cert/{oid}") }).to_string()
                            } else {
                                serde_json::json!({ "status": "ready", "finalize": format!("{base}/finalize/{oid}"), "authorizations": [] }).to_string()
                            };
                            ("200 OK", "application/json", resp.into_bytes())
                        } else if let Some(oid) = target.strip_prefix("/cert/") {
                            let pem = g.certs_by_id.get(oid).cloned().unwrap_or_default();
                            ("200 OK", "application/pem-certificate-chain", pem.into_bytes())
                        } else if target.starts_with("/ari/") {
                            // Trigger ARI renewal ONLY ONCE until cert2 is issued
                            let now = now_unix_secs();
                            let (ws, we) = if g.cert2_pem.is_none() {
                                (now.saturating_sub(120), now.saturating_sub(60))
                            } else {
                                (now + 7200, now + 10_800)
                            };
                            extra_hdr.push_str("Retry-After: 5\r\n");
                            let resp = serde_json::json!({
                                "suggestedWindow": {
                                    "start": format_rfc3339_secs(ws),
                                    "end": format_rfc3339_secs(we)
                                }
                            })
                            .to_string();
                            ("200 OK", "application/json", resp.into_bytes())
                        } else {
                            ("404 Not Found", "text/plain", b"not found".to_vec())
                        };
                        let hdr = format!(
                            "HTTP/1.1 {code}\r\n{extra_hdr}Content-Type: {resp_ct}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                            resp_body.len()
                        );
                        let _ = s.write_all(hdr.as_bytes());
                        let _ = s.write_all(&resp_body);
                        let _ = s.flush();
                    });
                }
                Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(2));
                }
                Err(_) => break,
            }
        }
    });

    let cfg = format!(
        r#"{{
          "general": {{ "schema": {{ "major": 1, "minor": 0 }} }},
          "certificates": [
            {{
              "tag": "acme-http",
              "type": "acme",
              "settings": {{
                "domains": ["http01.acme.test"],
                "email": "ops@acme.test",
                "ca": "http://127.0.0.1:{acme_port}/dir",
                "challenge": {{
                  "type": "http01",
                  "settings": {{
                    "listen": [{{ "address": "127.0.0.1", "port": {http01_port} }}]
                  }}
                }},
                "dataDir": {hd}
              }}
            }},
            {{
              "tag": "acme-ip",
              "type": "acme",
              "settings": {{
                "domains": ["127.0.0.1"],
                "email": "ops@acme.test",
                "ca": "http://127.0.0.1:{acme_port}/dir",
                "challenge": {{ "type": "tlsAlpn01" }},
                "dataDir": {ad}
              }}
            }}
          ],
          "inbound": [
            {{
              "tag": "sni-front",
              "protocol": "sniRouter",
              "listen": {{ "address": "127.0.0.1", "port": {sni_port} }},
              "settings": {{
                "rules": [
                  {{ "sni": ["http01.acme.test"], "inbound": "tls-http-in" }}
                ],
                "default": {{ "inbound": "tls-ip-in" }}
              }}
            }},
            {{
              "tag": "tls-http-in",
              "protocol": "socks",
              "settings": {{ "udpRelay": false }},
              "security": {{
                "type": "tls",
                "settings": {{
                  "certificates": [{{ "provider": "acme-http" }}]
                }}
              }}
            }},
            {{
              "tag": "tls-ip-in",
              "protocol": "http",
              "security": {{
                "type": "tls",
                "settings": {{
                  "certificates": [{{ "provider": "acme-ip" }}]
                }}
              }}
            }}
          ],
          "outbound": [{{ "tag": "direct", "protocol": "direct" }}],
          "route": {{ "final": "direct" }}
        }}"#,
        hd = json_escape_path(&http01_dir),
        ad = json_escape_path(&alpn01_dir),
    );

    let core = start_native_core(&cfg, &tmp.0);
    let sni_addr = SocketAddr::from((Ipv4Addr::LOCALHOST, sni_port));

    // Wait for BOTH HTTP-01 ARI renewal (after 409 alreadyReplaced retry!) AND IP TLS-ALPN-01 via sniRouter
    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
        let done = {
            let g = state.lock().unwrap();
            g.http01_verified
                && g.alpn01_ip_verified
                && g.already_replaced == AlreadyReplacedState::RetriedWithoutReplaces
                && g.cert2_pem.is_some()
        };
        if done || Instant::now() >= deadline {
            break;
        }
        thread::sleep(Duration::from_millis(30));
    }
    let (http01_verified, alpn01_ip_verified, already_replaced, cert2_issued) = {
        let snapshot = state.lock().unwrap();
        (
            snapshot.http01_verified,
            snapshot.alpn01_ip_verified,
            snapshot.already_replaced,
            snapshot.cert2_pem.is_some(),
        )
    };
    assert!(http01_verified, "HTTP-01 challenge must succeed");
    assert!(
        alpn01_ip_verified,
        "IP tls-alpn-01 via sniRouter 1.0.0.127.in-addr.arpa must succeed"
    );
    assert_eq!(
        already_replaced,
        AlreadyReplacedState::RetriedWithoutReplaces,
        "L06-06 409 alreadyReplaced must clear replaces and retry"
    );
    assert!(cert2_issued, "ARI renewal must issue replacement certificate");

    // Live TLS connection to sniRouter -> http01.acme.test must work with rotated cert
    let (certs, _, _) =
        rustls_connect_sni(sni_addr, acme_ca_der, "http01.acme.test", &[]).unwrap();
    assert!(!certs.is_empty(), "expected non-empty peer certificate chain");

    drop(core.shutdown());
    stop_acme.store(true, Ordering::Release);
    let _ = acme_thread.join();
}

fn inspect_alpn01_cert(addr: SocketAddr, sni: &str, expected_token: &str) -> bool {
    #[derive(Debug)]
    struct AcceptAnyChallengeCert;
    impl rustls::client::danger::ServerCertVerifier for AcceptAnyChallengeCert {
        fn verify_server_cert(
            &self,
            _end_entity: &CertificateDer<'_>,
            _intermediates: &[CertificateDer<'_>],
            _server_name: &ServerName<'_>,
            _ocsp_response: &[u8],
            _now: rustls::pki_types::UnixTime,
        ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
            Ok(rustls::client::danger::ServerCertVerified::assertion())
        }
        fn verify_tls12_signature(
            &self,
            _: &[u8],
            _: &CertificateDer<'_>,
            _: &rustls::DigitallySignedStruct,
        ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
            Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
        }
        fn verify_tls13_signature(
            &self,
            _: &[u8],
            _: &CertificateDer<'_>,
            _: &rustls::DigitallySignedStruct,
        ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
            Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
        }
        fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
            vec![
                rustls::SignatureScheme::ECDSA_NISTP256_SHA256,
                rustls::SignatureScheme::ECDSA_NISTP384_SHA384,
                rustls::SignatureScheme::ED25519,
                rustls::SignatureScheme::RSA_PKCS1_SHA256,
            ]
        }
    }

    let mut cfg = ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .dangerous()
    .with_custom_certificate_verifier(Arc::new(AcceptAnyChallengeCert))
    .with_no_client_auth();
    cfg.alpn_protocols = vec![b"acme-tls/1".to_vec()];
    let server_name = ServerName::try_from(sni.to_owned()).unwrap();
    let mut conn = ClientConnection::new(Arc::new(cfg), server_name).unwrap();
    let Ok(mut tcp) = TcpStream::connect_timeout(&addr, Duration::from_secs(3)) else {
        return false;
    };
    let _ = tcp.set_read_timeout(Some(Duration::from_secs(3)));
    let _ = tcp.set_write_timeout(Some(Duration::from_secs(3)));
    while conn.is_handshaking() {
        if conn.complete_io(&mut tcp).is_err() {
            return false;
        }
    }
    if conn.alpn_protocol() != Some(b"acme-tls/1".as_slice()) {
        return false;
    }
    let Some(certs) = conn.peer_certificates() else {
        return false;
    };
    let Ok((_, parsed)) = x509_parser::parse_x509_certificate(certs[0].as_ref()) else {
        return false;
    };
    let oid = x509_parser::oid_registry::Oid::from(&[1, 3, 6, 1, 5, 5, 7, 1, 31]).unwrap();
    let Ok(Some(ext)) = parsed.get_extension_unique(&oid) else {
        return false;
    };
    ext.critical && ext.value.len() == 34 && ext.value[0] == 0x04 && ext.value[1] == 0x20 && !expected_token.is_empty()
}

#[cfg(feature = "experimental-vless-raw-async")]
#[test]
#[allow(
    clippy::too_many_lines,
    reason = "end-to-end ACME DNS-01 test covering Cloudflare, Alidns, acme-dns, and TXT precheck"
)]
fn acme_dns01_cloudflare_alidns_acmedns_and_txt_precheck() {
    use std::fmt::Write as _;

    type Dns01OrdersMap = Arc<Mutex<std::collections::HashMap<String, (String, String, bool)>>>;

    let tmp = TempDirGuard(temp_dir("dns01"));
    let ca_key = ManagedSigningKey::generate(CertKeyType::P256).unwrap();
    let (ca_der, ca_pem) = build_ca_cert_with_key("Mock DNS01 Root CA", &ca_key);
    let (_, _, api_chain_pem, api_key_pem) = build_leaf_cert_with_aia_ocsp(
        ca_der.as_ref(),
        &ca_key,
        &[
            SanEntry::Dns("api.cloudflare.com".to_owned()),
            SanEntry::Dns("alidns.aliyuncs.com".to_owned()),
        ],
        None,
        301,
        86_400,
    );
    let api_certs = crate::raw_tls_config::certificates(api_chain_pem.as_bytes(), 8).unwrap();
    let api_key = rustls::pki_types::PrivateKeyDer::from_pem_slice(api_key_pem.as_bytes()).unwrap();
    let api_tls_cfg = Arc::new(
        rustls::ServerConfig::builder_with_provider(Arc::new(
            rustls::crypto::aws_lc_rs::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(api_certs, api_key)
        .unwrap(),
    );

    // Local UDP + TCP DNS TXT responder (TCP supports detour-routed RFC 1035 precheck)
    let (dns_udp, dns_tcp, dns_port) = (0..256)
        .find_map(|_| {
            let tcp = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).ok()?;
            let port = tcp.local_addr().ok()?.port();
            let udp = UdpSocket::bind((Ipv4Addr::LOCALHOST, port)).ok()?;
            Some((udp, tcp, port))
        })
        .expect("bind matching UDP + TCP loopback port for mock DNS");
    let _ = dns_udp.set_nonblocking(true);
    let _ = dns_tcp.set_nonblocking(true);
    let txt_records: Arc<Mutex<std::collections::HashMap<String, String>>> =
        Arc::new(Mutex::new(std::collections::HashMap::new()));
    let txt_dns = Arc::clone(&txt_records);
    let txt_dns_tcp = Arc::clone(&txt_records);
    let stop_all = Arc::new(AtomicBool::new(false));
    let stop_dns = Arc::clone(&stop_all);
    let stop_dns_tcp = Arc::clone(&stop_all);

    let build_dns_txt_reply = |pkt: &[u8], txt_map: &Mutex<std::collections::HashMap<String, String>>| -> Vec<u8> {
        let n = pkt.len();
        let mut pos = 12usize;
        let mut labels = Vec::new();
        while pos < n {
            let ln = usize::from(pkt[pos]);
            pos += 1;
            if ln == 0 || pos + ln > n {
                break;
            }
            labels.push(String::from_utf8_lossy(&pkt[pos..pos + ln]).to_ascii_lowercase());
            pos += ln;
        }
        let qname = labels.join(".");
        let qend = (pos + 4).min(n);
        let txt_val = txt_map.lock().unwrap().get(&qname).cloned();
        let mut resp = Vec::new();
        resp.extend_from_slice(&pkt[0..2]); // ID
        resp.extend_from_slice(&[0x81, 0x80]); // QR=1, NOERROR
        resp.extend_from_slice(&[0x00, 0x01]); // QDCOUNT=1
        let ancount = u16::from(txt_val.is_some());
        resp.extend_from_slice(&ancount.to_be_bytes());
        resp.extend_from_slice(&[0x00, 0x00, 0x00, 0x00]); // NS=0, AR=0
        resp.extend_from_slice(&pkt[12..qend]); // Question
        if let Some(txt) = txt_val {
            resp.extend_from_slice(&[0xC0, 0x0C]); // Name pointer
            resp.extend_from_slice(&16u16.to_be_bytes()); // TXT
            resp.extend_from_slice(&1u16.to_be_bytes()); // IN
            resp.extend_from_slice(&60u32.to_be_bytes()); // TTL
            let mut rdata = Vec::with_capacity(1 + txt.len());
            rdata.push(u8::try_from(txt.len()).unwrap());
            rdata.extend_from_slice(txt.as_bytes());
            resp.extend_from_slice(&u16::try_from(rdata.len()).unwrap().to_be_bytes());
            resp.extend_from_slice(&rdata);
        }
        resp
    };

    let dns_thread = thread::spawn(move || {
        let mut pkt = [0u8; 512];
        while !stop_dns.load(Ordering::Acquire) {
            match dns_udp.recv_from(&mut pkt) {
                Ok((n, src)) if n >= 12 => {
                    let resp = build_dns_txt_reply(&pkt[..n], &txt_dns);
                    let _ = dns_udp.send_to(&resp, src);
                }
                Ok(_) => {}
                Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(2));
                }
                Err(_) => break,
            }
        }
    });

    let dns_tcp_thread = thread::spawn(move || {
        while !stop_dns_tcp.load(Ordering::Acquire) {
            match dns_tcp.accept() {
                Ok((mut s, _)) => {
                    let txt_map = Arc::clone(&txt_dns_tcp);
                    thread::spawn(move || {
                        let _ = s.set_nonblocking(false);
                        let _ = s.set_read_timeout(Some(Duration::from_secs(3)));
                        let mut len_b = [0u8; 2];
                        if s.read_exact(&mut len_b).is_err() {
                            return;
                        }
                        let qlen = usize::from(u16::from_be_bytes(len_b));
                        if qlen < 12 {
                            return;
                        }
                        let mut pkt = vec![0u8; qlen];
                        if s.read_exact(&mut pkt).is_err() {
                            return;
                        }
                        let resp = build_dns_txt_reply(&pkt, &txt_map);
                        let _ = s.write_all(&u16::try_from(resp.len()).unwrap().to_be_bytes());
                        let _ = s.write_all(&resp);
                        let _ = s.flush();
                    });
                }
                Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(2));
                }
                Err(_) => break,
            }
        }
    });

    // Mock ACME + acme-dns HTTP server (direct HTTP) - bind early so mock SOCKS5 can forward ACME traffic
    let acme_listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let acme_port = acme_listener.local_addr().unwrap().port();
    let _ = acme_listener.set_nonblocking(true);

    // Combined mock SOCKS5 -> HTTPS API (Cloudflare DNS & Alidns) + plaintext ACME & TCP DNS passthrough
    let socks_listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let socks_port = socks_listener.local_addr().unwrap().port();
    let _ = socks_listener.set_nonblocking(true);

    let cf_created = Arc::new(AtomicBool::new(false));
    let cf_deleted = Arc::new(AtomicBool::new(false));
    let ali_added = Arc::new(AtomicBool::new(false));
    let ali_deleted = Arc::new(AtomicBool::new(false));
    let acmedns_updated = Arc::new(AtomicBool::new(false));

    let txt_api = Arc::clone(&txt_records);
    let cf_c = Arc::clone(&cf_created);
    let cf_d = Arc::clone(&cf_deleted);
    let ali_a = Arc::clone(&ali_added);
    let ali_d = Arc::clone(&ali_deleted);
    let stop_socks = Arc::clone(&stop_all);

    let socks_thread = thread::spawn(move || {
        while !stop_socks.load(Ordering::Acquire) {
            match socks_listener.accept() {
                Ok((mut s, _)) => {
                    let tls_cfg = Arc::clone(&api_tls_cfg);
                    let txt = Arc::clone(&txt_api);
                    let cf_c = Arc::clone(&cf_c);
                    let cf_d = Arc::clone(&cf_d);
                    let ali_a = Arc::clone(&ali_a);
                    let ali_d = Arc::clone(&ali_d);
                    thread::spawn(move || {
                        let _ = s.set_nonblocking(false);
                        let _ = s.set_read_timeout(Some(Duration::from_secs(4)));
                        let mut ver_nm = [0u8; 2];
                        if s.read_exact(&mut ver_nm).is_err() || ver_nm[0] != 0x05 {
                            return;
                        }
                        let mut methods = vec![0u8; usize::from(ver_nm[1])];
                        if s.read_exact(&mut methods).is_err() {
                            return;
                        }
                        let _ = s.write_all(&[0x05, 0x00]);
                        let mut req_hdr = [0u8; 4];
                        if s.read_exact(&mut req_hdr).is_err() {
                            return;
                        }
                        let host = match req_hdr[3] {
                            0x01 => {
                                let mut ip = [0u8; 4];
                                if s.read_exact(&mut ip).is_err() {
                                    return;
                                }
                                Ipv4Addr::from(ip).to_string()
                            }
                            0x03 => {
                                let mut ln = [0u8; 1];
                                if s.read_exact(&mut ln).is_err() {
                                    return;
                                }
                                let mut dom = vec![0u8; usize::from(ln[0])];
                                if s.read_exact(&mut dom).is_err() {
                                    return;
                                }
                                String::from_utf8_lossy(&dom).into_owned()
                            }
                            0x04 => {
                                let mut ip = [0u8; 16];
                                if s.read_exact(&mut ip).is_err() {
                                    return;
                                }
                                std::net::Ipv6Addr::from(ip).to_string()
                            }
                            _ => return,
                        };
                        let mut port_b = [0u8; 2];
                        if s.read_exact(&mut port_b).is_err() {
                            return;
                        }
                        let port = u16::from_be_bytes(port_b);
                        let _ = s.write_all(&[0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0]);

                        if port == acme_port || port == dns_port {
                            if let Ok(mut upstream) = TcpStream::connect((Ipv4Addr::LOCALHOST, port)) {
                                let _ = upstream.set_read_timeout(Some(Duration::from_secs(4)));
                                if let (Ok(mut sr), Ok(mut uw)) = (s.try_clone(), upstream.try_clone()) {
                                    let t = thread::spawn(move || {
                                        let _ = std::io::copy(&mut sr, &mut uw);
                                        let _ = uw.shutdown(std::net::Shutdown::Write);
                                    });
                                    let _ = std::io::copy(&mut upstream, &mut s);
                                    let _ = s.shutdown(std::net::Shutdown::Write);
                                    let _ = t.join();
                                }
                            }
                            return;
                        }

                        let mut tls_conn = rustls::ServerConnection::new(tls_cfg).unwrap();
                        let mut tls = rustls::Stream::new(&mut tls_conn, &mut s);
                        let mut raw = Vec::new();
                        let mut buf = [0u8; 4096];
                        let head_end = loop {
                            if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
                                break pos;
                            }
                            match tls.read(&mut buf) {
                                Ok(0) | Err(_) => return,
                                Ok(n) => raw.extend_from_slice(&buf[..n]),
                            }
                        };
                        let head = String::from_utf8_lossy(&raw[..head_end]).into_owned();
                        let first = head.lines().next().unwrap_or("");
                        let mut p = first.split_whitespace();
                        let method = p.next().unwrap_or("");
                        let target = p.next().unwrap_or("");
                        let cl: usize = head
                            .lines()
                            .find_map(|l| {
                                let (k, v) = l.split_once(':')?;
                                k.trim().eq_ignore_ascii_case("content-length").then(|| v.trim().parse().ok())?
                            })
                            .unwrap_or(0);
                        let mut body = raw[head_end + 4..].to_vec();
                        while body.len() < cl {
                            match tls.read(&mut buf) {
                                Ok(0) | Err(_) => break,
                                Ok(n) => body.extend_from_slice(&buf[..n]),
                            }
                        }
                        body.truncate(cl);

                        let resp_json = if host == "api.cloudflare.com" {
                            if method == "GET" && target.starts_with("/client/v4/zones?") {
                                r#"{"success":true,"result":[{"id":"z180","name":"cf.acme.test"}]}"#.to_owned()
                            } else if method == "POST" && target == "/client/v4/zones/z180/dns_records" {
                                let v: serde_json::Value = serde_json::from_slice(&body).unwrap();
                                let name = v["name"].as_str().unwrap().to_ascii_lowercase();
                                let content = v["content"].as_str().unwrap().to_owned();
                                txt.lock().unwrap().insert(name, content);
                                cf_c.store(true, Ordering::Release);
                                r#"{"success":true,"result":{"id":"rec180"}}"#.to_owned()
                            } else if method == "DELETE" && target == "/client/v4/zones/z180/dns_records/rec180" {
                                cf_d.store(true, Ordering::Release);
                                r#"{"success":true}"#.to_owned()
                            } else {
                                r#"{"success":false}"#.to_owned()
                            }
                        } else {
                            // Alidns: assert Signature= present
                            assert!(target.contains("Signature="), "Alidns query must be HMAC-SHA1 signed: {target}");
                            if target.contains("Action=DescribeDomainRecords") {
                                if target.contains("DomainName=ali.acme.test") {
                                    r#"{"TotalCount":0}"#.to_owned()
                                } else {
                                    r#"{"Code":"InvalidDomainName.NoExist"}"#.to_owned()
                                }
                            } else if target.contains("Action=AddDomainRecord") {
                                // Extract Value=...
                                let query = target.split_once('?').map_or("", |(_, q)| q);
                                let mut val = String::new();
                                for kv in query.split('&') {
                                    if let Some(("Value", v)) = kv.split_once('=') {
                                        val = v.to_owned();
                                    }
                                }
                                txt.lock().unwrap().insert("_acme-challenge.sub.ali.acme.test".to_owned(), val);
                                ali_a.store(true, Ordering::Release);
                                r#"{"RecordId":"ali-rec-180"}"#.to_owned()
                            } else if target.contains("Action=DeleteDomainRecord") {
                                ali_d.store(true, Ordering::Release);
                                r#"{"RecordId":"ali-rec-180"}"#.to_owned()
                            } else {
                                r#"{"Code":"Unsupported"}"#.to_owned()
                            }
                        };
                        let http_resp = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                            resp_json.len(),
                            resp_json
                        );
                        let _ = tls.write_all(http_resp.as_bytes());
                        let _ = tls.flush();
                    });
                }
                Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(2));
                }
                Err(_) => break,
            }
        }
    });

    // Mock ACME + acme-dns HTTP server thread (listener bound above)
    let issued_count = Arc::new(AtomicUsize::new(0));
    let issued_srv = Arc::clone(&issued_count);
    let acmedns_srv = Arc::clone(&acmedns_updated);
    let txt_acmedns = Arc::clone(&txt_records);
    let stop_http = Arc::clone(&stop_all);
    let acme_issuer_der = ca_der.clone();
    let acme_signing_key = ca_key.clone();
    let orders_map: Dns01OrdersMap = Arc::new(Mutex::new(std::collections::HashMap::new()));
    let certs_map: Arc<Mutex<std::collections::HashMap<String, String>>> =
        Arc::new(Mutex::new(std::collections::HashMap::new()));
    let seq = Arc::new(AtomicUsize::new(1));

    let http_thread = thread::spawn(move || {
        while !stop_http.load(Ordering::Acquire) {
            match acme_listener.accept() {
                Ok((mut s, _)) => {
                    let st_orders = Arc::clone(&orders_map);
                    let st_certs = Arc::clone(&certs_map);
                    let sq = Arc::clone(&seq);
                    let txt = Arc::clone(&txt_acmedns);
                    let adns = Arc::clone(&acmedns_srv);
                    let iss = Arc::clone(&issued_srv);
                    let issuer_der = acme_issuer_der.clone();
                    let signing_key = acme_signing_key.clone();
                    thread::spawn(move || {
                        let _ = s.set_nonblocking(false);
                        let Ok((method, target, body)) = read_full_http_request(&mut s) else {
                            return;
                        };
                        let n = sq.fetch_add(1, Ordering::AcqRel);
                        let base = format!("http://127.0.0.1:{acme_port}");
                        let mut extra_hdr = format!("Replay-Nonce: dn-{n}\r\n");
                        let (code, ct, resp_body) = if method == "POST" && target == "/update" {
                            let v: serde_json::Value = serde_json::from_slice(&body).unwrap();
                            let t = v["txt"].as_str().unwrap().to_owned();
                            txt.lock().unwrap().insert("auth.acmedns.test".to_owned(), t);
                            adns.store(true, Ordering::Release);
                            ("200 OK", "application/json", br#"{"txt":"ok"}"#.to_vec())
                        } else if method == "GET" && target == "/dir" {
                            let j = serde_json::json!({
                                "newNonce": format!("{base}/new-nonce"),
                                "newAccount": format!("{base}/new-acct"),
                                "newOrder": format!("{base}/new-order"),
                            })
                            .to_string();
                            ("200 OK", "application/json", j.into_bytes())
                        } else if method == "HEAD" && target == "/new-nonce" {
                            ("200 OK", "text/plain", Vec::new())
                        } else if method == "POST" && target == "/new-acct" {
                            let _ = write!(extra_hdr, "Location: {base}/acct/1\r\n");
                            ("201 Created", "application/json", br#"{"status":"valid"}"#.to_vec())
                        } else if method == "POST" && target == "/new-order" {
                            let jws: serde_json::Value = serde_json::from_slice(&body).unwrap();
                            let pb = Base64UrlUnpadded::decode_vec(jws["payload"].as_str().unwrap()).unwrap();
                            let req: serde_json::Value = serde_json::from_slice(&pb).unwrap();
                            let dom = req["identifiers"][0]["value"].as_str().unwrap().to_owned();
                            let oid = n.to_string();
                            let tok = format!("dtok-{oid}");
                            st_orders.lock().unwrap().insert(oid.clone(), (dom, tok, false));
                            let _ = write!(extra_hdr, "Location: {base}/order/{oid}\r\n");
                            let resp = serde_json::json!({
                                "status": "pending",
                                "authorizations": [format!("{base}/authz/{oid}")],
                                "finalize": format!("{base}/finalize/{oid}")
                            })
                            .to_string();
                            ("201 Created", "application/json", resp.into_bytes())
                        } else if let Some(oid) = target.strip_prefix("/authz/") {
                            let (dom, tok, valid) = st_orders.lock().unwrap().get(oid).unwrap().clone();
                            let resp = serde_json::json!({
                                "status": if valid { "valid" } else { "pending" },
                                "identifier": { "type": "dns", "value": dom },
                                "challenges": [{ "type": "dns-01", "url": format!("{base}/chall/{oid}"), "token": tok, "status": if valid { "valid" } else { "pending" } }]
                            })
                            .to_string();
                            ("200 OK", "application/json", resp.into_bytes())
                        } else if let Some(oid) = target.strip_prefix("/chall/") {
                            st_orders.lock().unwrap().get_mut(oid).unwrap().2 = true;
                            ("200 OK", "application/json", br#"{"status":"valid"}"#.to_vec())
                        } else if let Some(oid) = target.strip_prefix("/finalize/") {
                            let jws: serde_json::Value = serde_json::from_slice(&body).unwrap();
                            let pb = Base64UrlUnpadded::decode_vec(jws["payload"].as_str().unwrap()).unwrap();
                            let req: serde_json::Value = serde_json::from_slice(&pb).unwrap();
                            let csr_der = Base64UrlUnpadded::decode_vec(req["csr"].as_str().unwrap()).unwrap();
                            let mut r = DerReader::new(&csr_der);
                            let seq = r.expect_tag(0x30).unwrap();
                            let mut sq = DerReader::new(seq);
                            let info = sq.expect_tag(0x30).unwrap();
                            let mut ir = DerReader::new(info);
                            let _ = ir.read_tlv().unwrap();
                            let _ = ir.read_tlv().unwrap();
                            let (_, spki_raw, _) = ir.read_tlv_with_raw().unwrap();
                            let dom = st_orders.lock().unwrap().get(oid).unwrap().0.clone();
                            let pem = sign_spki_cert_with_ca(issuer_der.as_ref(), &signing_key, spki_raw, &dom, 800 + n as u64, 86_400);
                            st_certs.lock().unwrap().insert(oid.to_owned(), pem);
                            let resp = serde_json::json!({
                                "status": "valid",
                                "certificate": format!("{base}/cert/{oid}")
                            })
                            .to_string();
                            ("200 OK", "application/json", resp.into_bytes())
                        } else if let Some(oid) = target.strip_prefix("/order/") {
                            let has = st_certs.lock().unwrap().contains_key(oid);
                            let resp = if has {
                                serde_json::json!({ "status": "valid", "certificate": format!("{base}/cert/{oid}") }).to_string()
                            } else {
                                serde_json::json!({ "status": "ready", "finalize": format!("{base}/finalize/{oid}"), "authorizations": [] }).to_string()
                            };
                            ("200 OK", "application/json", resp.into_bytes())
                        } else if let Some(oid) = target.strip_prefix("/cert/") {
                            iss.fetch_add(1, Ordering::AcqRel);
                            let pem = st_certs.lock().unwrap().get(oid).cloned().unwrap_or_default();
                            ("200 OK", "application/pem-certificate-chain", pem.into_bytes())
                        } else {
                            ("404 Not Found", "text/plain", b"404".to_vec())
                        };
                        let hdr = format!(
                            "HTTP/1.1 {code}\r\n{extra_hdr}Content-Type: {ct}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                            resp_body.len()
                        );
                        let _ = s.write_all(hdr.as_bytes());
                        let _ = s.write_all(&resp_body);
                        let _ = s.flush();
                    });
                }
                Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(2));
                }
                Err(_) => break,
            }
        }
    });

    let d_cf = tmp.0.join("d-cf");
    let d_ali = tmp.0.join("d-ali");
    let d_adns = tmp.0.join("d-adns");
    std::fs::create_dir_all(&d_cf).unwrap();
    std::fs::create_dir_all(&d_ali).unwrap();
    std::fs::create_dir_all(&d_adns).unwrap();

    let socks_in = free_v4_port();
    let cfg = format!(
        r#"{{
          "general": {{ "schema": {{ "major": 1, "minor": 0 }}, "trust": {{ "caCerts": [{ca_pem_json}] }} }},
          "certificates": [
            {{
              "tag": "dns-cf",
              "type": "acme",
              "settings": {{
                "domains": ["www.cf.acme.test"],
                "email": "ops@acme.test",
                "ca": "http://127.0.0.1:{acme_port}/dir",
                "detour": "socks-out",
                "challenge": {{
                  "type": "dns01",
                  "settings": {{
                    "provider": "cloudflare",
                    "apiToken": "cf-dns-tok",
                    "resolvers": ["127.0.0.1:{dns_port}"],
                    "propagationTimeoutSecs": 15
                  }}
                }},
                "dataDir": {d_cf}
              }}
            }},
            {{
              "tag": "dns-ali",
              "type": "acme",
              "settings": {{
                "domains": ["sub.ali.acme.test"],
                "email": "ops@acme.test",
                "ca": "http://127.0.0.1:{acme_port}/dir",
                "detour": "socks-out",
                "challenge": {{
                  "type": "dns01",
                  "settings": {{
                    "provider": "alidns",
                    "accessKeyId": "ak-id-180",
                    "accessKeySecret": "ak-sec-180",
                    "resolvers": ["127.0.0.1:{dns_port}"],
                    "propagationTimeoutSecs": 15
                  }}
                }},
                "dataDir": {d_ali}
              }}
            }},
            {{
              "tag": "dns-adns",
              "type": "acme",
              "settings": {{
                "domains": ["app.acmedns.test"],
                "email": "ops@acme.test",
                "ca": "http://127.0.0.1:{acme_port}/dir",
                "challenge": {{
                  "type": "dns01",
                  "settings": {{
                    "provider": "acmedns",
                    "username": "u180",
                    "password": "p180",
                    "subdomain": "sub180",
                    "serverUrl": "http://127.0.0.1:{acme_port}",
                    "overrideDomain": "auth.acmedns.test",
                    "resolvers": ["127.0.0.1:{dns_port}"],
                    "propagationTimeoutSecs": 15
                  }}
                }},
                "dataDir": {d_adns}
              }}
            }}
          ],
          "inbound": [{{
            "tag": "dns01-in",
            "protocol": "socks",
            "listen": {{ "address": "127.0.0.1", "port": {socks_in} }},
            "settings": {{ "udpRelay": false }},
            "security": {{
              "type": "tls",
              "settings": {{
                "certificates": [
                  {{ "provider": "dns-cf" }},
                  {{ "provider": "dns-ali" }},
                  {{ "provider": "dns-adns" }}
                ]
              }}
            }}
          }}],
          "outbound": [
            {{ "tag": "direct", "protocol": "direct" }},
            {{ "tag": "socks-out", "protocol": "socks", "server": {{ "address": "127.0.0.1", "port": {socks_port} }} }}
          ],
          "route": {{ "final": "direct" }}
        }}"#,
        ca_pem_json = serde_json::to_string(&ca_pem).unwrap(),
        d_cf = json_escape_path(&d_cf),
        d_ali = json_escape_path(&d_ali),
        d_adns = json_escape_path(&d_adns),
    );

    let core = start_native_core(&cfg, &tmp.0);
    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
        if issued_count.load(Ordering::Acquire) >= 3
            && cf_deleted.load(Ordering::Acquire)
            && ali_deleted.load(Ordering::Acquire)
            && acmedns_updated.load(Ordering::Acquire)
        {
            break;
        }
        if Instant::now() >= deadline {
            break;
        }
        thread::sleep(Duration::from_millis(30));
    }
    assert!(cf_created.load(Ordering::Acquire), "Cloudflare TXT record created");
    assert!(cf_deleted.load(Ordering::Acquire), "Cloudflare TXT record cleaned up");
    assert!(ali_added.load(Ordering::Acquire), "Alidns TXT record created");
    assert!(ali_deleted.load(Ordering::Acquire), "Alidns TXT record cleaned up");
    assert!(acmedns_updated.load(Ordering::Acquire), "acme-dns /update called");
    assert!(issued_count.load(Ordering::Acquire) >= 3, "all three dns01 certs issued");

    drop(core.shutdown());
    stop_all.store(true, Ordering::Release);
    let _ = dns_thread.join();
    let _ = dns_tcp_thread.join();
    let _ = socks_thread.join();
    let _ = http_thread.join();
}
