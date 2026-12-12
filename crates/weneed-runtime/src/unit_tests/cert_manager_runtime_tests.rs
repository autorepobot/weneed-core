// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

use aws_lc_rs::digest::{self, SHA1_FOR_LEGACY_USE_ONLY};
use rustls::ServerConfig;
use rustls::pki_types::{CertificateDer, ServerName};
use rustls::sign::{CertifiedKey, SingleCertAndKey};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use weneed_config_adapter::{
    AcmeDns01Plan, AcmeDns01ProviderPlan, CertKeyType, NativeTrustPlan, RemoteOrigin,
    load_core_config_json_at,
};
use weneed_reality_server_flight::CancellationToken;

use crate::cert_crypto::{
    DerReader, ManagedSigningKey, SanEntry, build_tls_alpn01_challenge_cert_at,
    der_integer_unsigned, der_seq_vecs, der_tlv, now_unix_secs, pem_encode, sign_local_ca_leaf_at,
    validate_and_load_local_ca_at,
};
use crate::cert_http::{CertHttpClient, CertHttpTrust, default_dns01_resolvers};
use crate::cert_manager::{
    ActiveAlpn01Challenge, CertificateProviderRegistry, Http01ChallengeRegistry,
    RuntimeCertUrlTransport, TlsAlpn01Coordinator, wait_dns01_propagation,
};
use crate::live_reload::{CertProviderBackend, LiveReloadRegistry};
use crate::raw_tls_config::{AcceptServerTlsOutcome, ServerTlsEndpoint, accept_server_tls_async};
use crate::rule_set_manager::prepare_detours_map;

static ATOMIC_TMP_SEQ: AtomicUsize = AtomicUsize::new(1);

fn build_ca_cert_with_gen_times(
    cn: &str,
    ca_key: &ManagedSigningKey,
    not_before_gen: &str,
    not_after_gen: &str,
) -> (CertificateDer<'static>, String) {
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
    serial[0] = 0x21;
    serial[7] = 0x07;
    let validity = der_seq_vecs(&[
        der_tlv(0x18, not_before_gen.as_bytes()),
        der_tlv(0x18, not_after_gen.as_bytes()),
    ]);
    let name = der_seq_vecs(&[der_tlv(
        0x31,
        &der_seq_vecs(&[
            der_tlv(0x06, &[0x55, 0x04, 0x03]),
            der_tlv(0x0C, cn.as_bytes()),
        ]),
    )]);
    let bc_ext = der_seq_vecs(&[
        der_tlv(0x06, &[0x55, 0x1D, 0x13]),
        vec![0x01, 0x01, 0xFF],
        der_tlv(0x04, &der_seq_vecs(&[vec![0x01, 0x01, 0xFF]])),
    ]);
    let ku_ext = der_seq_vecs(&[
        der_tlv(0x06, &[0x55, 0x1D, 0x0F]),
        vec![0x01, 0x01, 0xFF],
        der_tlv(0x04, &der_tlv(0x03, &[0x01, 0x86])),
    ]);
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

fn temp_test_dir(tag: &str) -> std::path::PathBuf {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let seq = ATOMIC_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "weneed-cert-stage6-{tag}-{}-{nanos}-{seq}",
        std::process::id()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn test_live_reload() -> Arc<LiveReloadRegistry> {
    LiveReloadRegistry::new(&NativeTrustPlan::default()).unwrap()
}

#[cfg(feature = "experimental-vless-raw-async")]
#[test]
#[allow(
    clippy::too_many_lines,
    reason = "sequential end-to-end DNS-01 propagation timeout and SOCKS5 detour test"
)]
fn dns01_timeout_zero_default_resolvers_and_detour() {
    let defs = default_dns01_resolvers(false);
    assert_eq!(
        defs,
        vec![
            SocketAddr::from((Ipv4Addr::new(1, 1, 1, 1), 53)),
            SocketAddr::from((Ipv4Addr::new(8, 8, 8, 8), 53)),
        ]
    );

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    rt.block_on(async {
        let platform = crate::PlatformNetwork::new(
            Arc::new(crate::AllowAllSocketPolicy),
            crate::PlatformNetworkCoverage::all(),
        );
        let cancel = CancellationToken::new();

        // 1. `propagationTimeoutSecs: 0` skips DNS precheck immediately even if resolver is unreachable.
        let plan_skip = AcmeDns01Plan {
            provider: AcmeDns01ProviderPlan::AcmeDns {
                username: "u".into(),
                password: weneed_config_adapter::RedactedSecret::new("p".to_owned()),
                subdomain: "s".into(),
                server_url: "https://127.0.0.1:1".into(),
                server_origin: RemoteOrigin {
                    https: true,
                    host: "127.0.0.1".into(),
                    port: 1,
                },
                is_loopback_http: false,
            },
            ttl_secs: 60,
            propagation_delay_secs: 0,
            propagation_timeout_secs: 0,
            resolvers: vec![SocketAddr::from((Ipv4Addr::LOCALHOST, 1))].into_boxed_slice(),
            override_domain: None,
        };
        let direct_http = CertHttpClient {
            platform: platform.clone(),
            live_reload: None,
            transport: None,
            detour_index: None,
            domain_resolver: None,
            user_agent: "test".into(),
            trust: CertHttpTrust::Default,
        };
        let t0 = Instant::now();
        wait_dns01_propagation(
            &plan_skip,
            &direct_http,
            "_acme-challenge.skip.test",
            "val",
            None,
            &cancel,
        )
        .await
        .unwrap();
        assert!(t0.elapsed() < Duration::from_secs(1));

        // 2. TCP DNS-01 TXT query routed over SOCKS5 `detour`.
        let dns_listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let dns_port = dns_listener.local_addr().unwrap().port();
        let dns_task = tokio::spawn(async move {
            let (mut s, _) = dns_listener.accept().await.unwrap();
            let mut len_buf = [0u8; 2];
            s.read_exact(&mut len_buf).await.unwrap();
            let qlen = u16::from_be_bytes(len_buf) as usize;
            let mut q = vec![0u8; qlen];
            s.read_exact(&mut q).await.unwrap();
            // Build valid TXT response copying question section.
            let mut resp = Vec::new();
            resp.extend_from_slice(&q[..2]); // txid
            resp.extend_from_slice(&0x8180u16.to_be_bytes());
            resp.extend_from_slice(&1u16.to_be_bytes()); // QD=1
            resp.extend_from_slice(&1u16.to_be_bytes()); // AN=1
            resp.extend_from_slice(&0u16.to_be_bytes());
            resp.extend_from_slice(&0u16.to_be_bytes());
            resp.extend_from_slice(&q[12..]);
            // Answer: pointer 0xC00C, type 16 (TXT), class 1, ttl 60, rdlength, 1 TXT string
            let txt = b"detour-txt-ok";
            resp.extend_from_slice(&[0xC0, 0x0C, 0, 16, 0, 1, 0, 0, 0, 60]);
            resp.extend_from_slice(&u16::try_from(1 + txt.len()).unwrap().to_be_bytes());
            resp.push(u8::try_from(txt.len()).unwrap());
            resp.extend_from_slice(txt);
            s.write_all(&u16::try_from(resp.len()).unwrap().to_be_bytes())
                .await
                .unwrap();
            s.write_all(&resp).await.unwrap();
        });

        let socks_listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let socks_port = socks_listener.local_addr().unwrap().port();
        let detour_hit = Arc::new(AtomicUsize::new(0));
        let detour_hit_srv = Arc::clone(&detour_hit);
        let socks_task = tokio::spawn(async move {
            let (mut client, _) = socks_listener.accept().await.unwrap();
            let mut g = [0u8; 3];
            client.read_exact(&mut g).await.unwrap();
            client.write_all(&[5, 0]).await.unwrap();
            let mut hdr = [0u8; 4];
            client.read_exact(&mut hdr).await.unwrap();
            assert_eq!(hdr[3], 1); // IPv4
            let mut dst = [0u8; 6];
            client.read_exact(&mut dst).await.unwrap();
            let target_ip = Ipv4Addr::new(dst[0], dst[1], dst[2], dst[3]);
            let target_port = u16::from_be_bytes([dst[4], dst[5]]);
            assert_eq!(target_port, dns_port);
            detour_hit_srv.fetch_add(1, Ordering::Relaxed);
            let mut upstream = tokio::net::TcpStream::connect((target_ip, target_port))
                .await
                .unwrap();
            client
                .write_all(&[5, 0, 0, 1, 127, 0, 0, 1, 0, 0])
                .await
                .unwrap();
            let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
        });

        let dir = temp_test_dir("dns01-detour");
        let cfg_json = format!(
            r#"{{
                "general": {{"schema": {{"major": 1, "minor": 0}}}},
                "inbound": [{{"tag": "in-s", "protocol": "socks", "listen": {{"address": "127.0.0.1", "port": 18090}}, "settings": {{"udpRelay": false}}}}],
                "outbound": [{{"tag": "socks-d", "protocol": "socks", "server": {{"address": "127.0.0.1", "port": {socks_port}}}}}],
                "route": {{"final": "socks-d"}}
            }}"#
        );
        let plan = load_core_config_json_at(&cfg_json, &dir).unwrap();
        let detours = prepare_detours_map(
            &plan,
            vec![0],
            &platform,
            None,
            None,
            &Arc::new(OnceLock::new()),
        )
        .unwrap();
        let transport = Arc::new(RuntimeCertUrlTransport::new(
            platform.clone(),
            None,
            detours,
        ));
        let detour_http = CertHttpClient {
            platform,
            live_reload: None,
            transport: Some(transport),
            detour_index: Some(0),
            domain_resolver: None,
            user_agent: "test".into(),
            trust: CertHttpTrust::Default,
        };
        let plan_detour = AcmeDns01Plan {
            resolvers: vec![SocketAddr::from((Ipv4Addr::LOCALHOST, dns_port))].into_boxed_slice(),
            propagation_timeout_secs: 5,
            ..plan_skip
        };
        wait_dns01_propagation(
            &plan_detour,
            &detour_http,
            "_acme-challenge.detour.example",
            "detour-txt-ok",
            None,
            &cancel,
        )
        .await
        .unwrap();
        assert_eq!(detour_hit.load(Ordering::Relaxed), 1);
        let _ = tokio::join!(dns_task, socks_task);
        let _ = std::fs::remove_dir_all(&dir);
    });
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "end-to-end TLS-ALPN-01 isolation setup and handshake test"
)]
fn tls_alpn01_isolated_from_non_acme_plain_tls_listener() {
    let ca_key = ManagedSigningKey::generate(CertKeyType::P256).unwrap();
    let (ca_der, ca_pem) = build_ca_cert_with_gen_times(
        "Plain TLS Root",
        &ca_key,
        "20200101000000Z",
        "20350101000000Z",
    );
    let ca = validate_and_load_local_ca_at(&ca_pem, ca_key.pem_str(), now_unix_secs()).unwrap();
    let (plain_der, plain_key) = sign_local_ca_leaf_at(
        &ca,
        "alpn.example.test",
        3600,
        CertKeyType::P256,
        &[SanEntry::Dns("alpn.example.test".to_owned())],
        now_unix_secs(),
    )
    .unwrap();
    let plain_der_bytes = plain_der.as_ref().to_vec();

    let (chal_der, chal_key) = build_tls_alpn01_challenge_cert_at(
        &SanEntry::Dns("alpn.example.test".to_owned()),
        "tok.thumb",
        now_unix_secs(),
    )
    .unwrap();
    let mut chal_srv = ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_no_client_auth()
    .with_cert_resolver(Arc::new(SingleCertAndKey::from(CertifiedKey::new(
        vec![chal_der],
        chal_key.to_rustls_signing_key().unwrap(),
    ))));
    chal_srv.alpn_protocols = vec![b"acme-tls/1".to_vec()];

    let reg = Arc::new(CertificateProviderRegistry {
        providers: HashMap::new(),
        http01: Arc::new(Http01ChallengeRegistry::default()),
        alpn01: Arc::new(TlsAlpn01Coordinator::default()),
    });
    reg.alpn01.install(ActiveAlpn01Challenge {
        provider_tag: "acme-p1".into(),
        challenge_sni_lower: "alpn.example.test".to_owned(),
        ip_identifier: None,
        server_config: Arc::new(chal_srv),
    });
    // Coordinator directly rejects empty `inplace_tags`
    assert!(reg.alpn01.find_matching(&[], Some("alpn.example.test"), None).is_none());
    assert!(
        reg.alpn01
            .find_matching(&["acme-p1".into()], Some("alpn.example.test"), None)
            .is_some()
    );

    let live = test_live_reload();
    live.set_cert_backend(Arc::clone(&reg) as Arc<dyn CertProviderBackend>);
    let mut plain_srv = ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_no_client_auth()
    .with_cert_resolver(Arc::new(SingleCertAndKey::from(CertifiedKey::new(
        vec![plain_der],
        plain_key.to_rustls_signing_key().unwrap(),
    ))));
    plain_srv.alpn_protocols = vec![b"h2".to_vec(), b"acme-tls/1".to_vec()];
    let plain_ep = ServerTlsEndpoint {
        config: Arc::new(plain_srv),
        inplace_acme_tags: Arc::from([]),
        reject_unknown_sni: false,
        registry: Some(Arc::clone(&live)),
    };

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    rt.block_on(async move {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let srv = tokio::spawn(async move {
            let (s, peer) = listener.accept().await.unwrap();
            Box::pin(accept_server_tls_async(
                s,
                &plain_ep,
                Some(peer.ip()),
                Some(IpAddr::V4(Ipv4Addr::LOCALHOST)),
                None,
            ))
            .await
        });

        let mut roots = rustls::RootCertStore::empty();
        roots.add(ca_der).unwrap();
        let mut cli_cfg = rustls::ClientConfig::builder_with_provider(Arc::new(
            rustls::crypto::aws_lc_rs::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
        cli_cfg.alpn_protocols = vec![b"acme-tls/1".to_vec()];
        let stream = tokio::net::TcpStream::connect((Ipv4Addr::LOCALHOST, port))
            .await
            .unwrap();
        let conn = rustls::ClientConnection::new(
            Arc::new(cli_cfg),
            ServerName::try_from("alpn.example.test").unwrap(),
        )
        .unwrap();
        let mut tls = crate::reality_async::RustlsAsyncStream::new(stream, conn);
        tls.complete_client_handshake().await.unwrap();
        let peer_leaf = tls.peer_certificates().unwrap()[0].as_ref().to_vec();
        assert_eq!(
            peer_leaf, plain_der_bytes,
            "plain TLS inbound with empty inplace_acme_tags must never serve ACME challenge cert"
        );
        let res = srv.await.unwrap().unwrap();
        assert!(matches!(res, AcceptServerTlsOutcome::Established(_)));
    });
}

