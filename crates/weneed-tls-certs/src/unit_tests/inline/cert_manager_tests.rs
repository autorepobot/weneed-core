// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::*;
use aws_lc_rs::digest::SHA1_FOR_LEGACY_USE_ONLY;
use weneed_config_adapter::{RemoteOrigin, load_core_config_json_at};
use crate::cert_crypto::{DerReader, der_integer_unsigned, der_seq_vecs, der_tlv};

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
        "weneed-cert-test-{tag}-{}-{nanos}-{seq}",
        std::process::id()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn test_live_reload() -> Arc<LiveReloadRegistry> {
    super::fixtures::registry()
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "end-to-end test verifies key 0600 permissions and runtime expired warm-cache deadlock rejection"
)]
fn cert_key_0600_and_runtime_expired_warm_cache_rejected() {
    let dir = temp_test_dir("l0802-runtime");
    let data_dir = dir.join("acme-data");
    std::fs::create_dir_all(&data_dir).unwrap();

    let ca_key = ManagedSigningKey::generate(CertKeyType::P256).unwrap();
    let (_, ca_pem) = build_ca_cert_with_gen_times(
        "CertManager Test CA",
        &ca_key,
        "20200101000000Z",
        "20350101000000Z",
    );
    let ca = validate_and_load_local_ca_at(&ca_pem, ca_key.pem_str(), now_unix_secs()).unwrap();
    let expired_at = now_unix_secs().saturating_sub(7200);
    let (leaf_der, leaf_key) = sign_local_ca_leaf_at(
        &ca,
        "self.example.test",
        60,
        CertKeyType::P256,
        &[SanEntry::Dns("self.example.test".to_owned())],
        expired_at,
    )
    .unwrap();
    let chain_pem = pem_encode("CERTIFICATE", leaf_der.as_ref());

    // Dummy initial cert/key to pass static file presence checks while testing expired runtime warm cache.
    let esc_dir = data_dir.to_string_lossy().replace('\\', "\\\\");
    let cfg = format!(
        r#"{{
            "general": {{"schema": {{"major": 1, "minor": 0}}}},
            "certificates": [{{
                "tag": "acme-self",
                "type": "acme",
                "settings": {{
                    "domains": ["self.example.test"],
                    "ca": "https://127.0.0.1:18443/dir",
                    "dataDir": "{esc_dir}",
                    "detour": "self-socks",
                    "challenge": {{"type": "http01", "settings": {{"listen": {{"address": "127.0.0.1", "port": 18083}}}}}}
                }}
            }}],
            "inbound": [{{
                "tag": "tls-in",
                "protocol": "socks",
                "listen": {{"address": "127.0.0.1", "port": 18447}},
                "settings": {{"udpRelay": false}},
                "security": {{"type": "tls", "settings": {{"certificates": [{{"provider": "acme-self"}}]}}}}
            }}],
            "outbound": [{{
                "tag": "self-socks",
                "protocol": "socks",
                "server": {{"address": "127.0.0.1", "port": 18447}},
                "settings": {{"udpRelay": false}},
                "security": {{"type": "tls", "settings": {{"serverName": "self.example.test"}}}}
            }}],
            "route": {{"final": "self-socks"}}
        }}"#
    );

    std::fs::write(data_dir.join("cert.pem"), &chain_pem).unwrap();
    std::fs::write(data_dir.join("cert.key"), leaf_key.pem_str()).unwrap();
    let plan = load_core_config_json_at(&cfg, &dir).unwrap();
    let NativeCertificateProviderKind::Acme(acme_plan) = &plan.certificate_providers()[0].kind
    else {
        panic!("expected acme");
    };
    let fp = fingerprint_acme(acme_plan);
    let meta = PersistedCertMetadataWire {
        provider_kind: "acme".to_owned(),
        issued_at_unix: expired_at,
        expires_at_unix: expired_at + 60,
        domains_fingerprint: fp,
        ari_cert_id: None,
        ari_next_check_unix: None,
        ari_window_start_unix: None,
        ari_window_end_unix: None,
        ari_selected_renew_unix: None,
        ari_last_replaced_cert_id: None,
    };
    write_flat_fixture(&data_dir, &chain_pem, leaf_key.pem_str(), &meta).expect("legacy fixture");
    atomic_write_private_key(&data_dir.join("account.key"), leaf_key.pem_str().as_bytes())
        .unwrap();

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        assert_eq!(
            std::fs::metadata(data_dir.join("cert.key"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o600
        );
        assert_eq!(
            std::fs::metadata(data_dir.join("account.key"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o600
        );
    }

    let live = test_live_reload();
    let Err(err) = PreparedCertificateManager::prepare_registry(&plan, &live) else {
        panic!("expected runtime rejection on expired warm cache");
    };
    assert!(
        err.contains("cold-start certificate bootstrap deadlock"),
        "unexpected error: {err}"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "end-to-end test verifies ACME caCert isolation, defaultServerName fallback, and AliDNS regionId"
)]
fn acme_cacert_isolated_default_server_name_and_alidns_region_id() {
    let dir = temp_test_dir("cacert-dsn-alidns");
    let make_acme = |dsn: &str| NativeAcmePlan {
        domains: vec![
            AcmeIdentifierPlan::DnsExact("a.example.test".to_owned()),
            AcmeIdentifierPlan::DnsExact("b.example.test".to_owned()),
        ]
        .into_boxed_slice(),
        default_server_name: dsn.into(),
        ca: AcmeCaPlan::CustomUrl {
            directory_url: "https://127.0.0.1:9443/dir".into(),
            origin: RemoteOrigin {
                https: true,
                host: "127.0.0.1".into(),
                port: 9443,
            },
            is_loopback_http: false,
        },
        email: None,
        account_key: None,
        data_dir: dir.clone(),
        key_type: CertKeyType::P256,
        profile: "".into(),
        external_account: None,
        ocsp_stapling: false,
        ca_cert: None,
        detour: None,
        detour_index: None,
        domain_resolver: None,
        challenge: AcmeChallengePlan::TlsAlpn01 {
            listen: Box::new([]),
        },
        detour_solely_self_dependent: false,
    };
    let p_a = make_acme("a.example.test");
    let p_b = make_acme("b.example.test");
    assert_ne!(fingerprint_acme(&p_a), fingerprint_acme(&p_b));
    let ord = ordered_acme_domains(&p_b);
    assert_eq!(ord[0].as_display_string(), "b.example.test");
    assert_eq!(ord[1].as_display_string(), "a.example.test");

    let q = build_alidns_signed_query(
        "akid",
        "secret",
        Some("cn-hangzhou"),
        None,
        None,
        &[("Action", "AddDomainRecord"), ("DomainName", "example.com")],
    )
    .unwrap();
    assert!(q.contains("RegionId=cn-hangzhou"), "{q}");
    assert!(q.contains("Signature="), "{q}");

    // Verify `acme.caCert` trust applies to ACME CA client and NEVER leaks to external DNS-01/OCSP client.
    let ca_a_key = ManagedSigningKey::generate(CertKeyType::P256).unwrap();
    let (_, ca_a_pem) = build_ca_cert_with_gen_times(
        "Private ACME Root A",
        &ca_a_key,
        "20200101000000Z",
        "20350101000000Z",
    );
    let ca_a = validate_and_load_local_ca_at(&ca_a_pem, ca_a_key.pem_str(), now_unix_secs()).unwrap();
    let (srv_der, srv_key) = sign_local_ca_leaf_at(
        &ca_a,
        "localhost",
        3600,
        CertKeyType::P256,
        &[SanEntry::Ip(IpAddr::V4(Ipv4Addr::LOCALHOST))],
        now_unix_secs(),
    )
    .unwrap();
    let srv_tls = Arc::new(
        ServerConfig::builder_with_provider(Arc::new(
            rustls::crypto::aws_lc_rs::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_cert_resolver(Arc::new(SingleCertAndKey::from(CertifiedKey::new(
            vec![srv_der],
            srv_key.to_rustls_signing_key().unwrap(),
        )))),
    );

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    rt.block_on(async move {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let srv_task = tokio::spawn(async move {
            for _ in 0..2 {
                let (mut tcp, _) = listener.accept().await.unwrap();
                let acceptor = tokio::spawn({
                    let cfg = Arc::clone(&srv_tls);
                    async move {
                        let mut conn = rustls::ServerConnection::new(cfg).unwrap();
                        let mut buf = [0u8; 1024];
                        loop {
                            while conn.wants_write() {
                                let mut out = Vec::new();
                                let _ = conn.write_tls(&mut out);
                                if tcp.write_all(&out).await.is_err() {
                                    return;
                                }
                            }
                            let n = match tcp.read(&mut buf).await {
                                Ok(n) if n > 0 => n,
                                _ => return,
                            };
                            let mut cur = std::io::Cursor::new(&buf[..n]);
                            if conn.read_tls(&mut cur).is_err() || conn.process_new_packets().is_err() {
                                while conn.wants_write() {
                                    let mut out = Vec::new();
                                    let _ = conn.write_tls(&mut out);
                                    let _ = tcp.write_all(&out).await;
                                }
                                return;
                            }
                            if !conn.is_handshaking() {
                                let mut req = [0u8; 512];
                                let _ = std::io::Read::read(&mut conn.reader(), &mut req);
                                let _ = std::io::Write::write_all(
                                    &mut conn.writer(),
                                    b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
                                );
                                let _ = std::io::Write::flush(&mut conn.writer());
                                while conn.wants_write() {
                                    let mut out = Vec::new();
                                    let _ = conn.write_tls(&mut out);
                                    let _ = tcp.write_all(&out).await;
                                }
                                return;
                            }
                        }
                    }
                });
                let _ = acceptor.await;
            }
        });

        let acme_trust =
            CertHttpTrust::from_tls_material(Some(&TlsMaterial::Inline(ca_a_pem.into()))).unwrap();
        let platform = weneed_platform_net::PlatformNetwork::new(
            Arc::new(weneed_platform_net::AllowAllSocketPolicy),
            weneed_platform_net::PlatformNetworkCoverage::all(),
        );
        let ca_http = CertHttpClient {
            platform: platform.clone(),
            live_reload: None,
            transport: None,
            detour_index: None,
            domain_resolver: None,
            user_agent: "weneed-test".into(),
            trust: acme_trust,
        };
        let ext_http = CertHttpClient {
            platform,
            live_reload: None,
            transport: None,
            detour_index: None,
            domain_resolver: None,
            user_agent: "weneed-test".into(),
            trust: CertHttpTrust::Default,
        };
        let cancel = CancellationToken::new();
        let url = format!("https://127.0.0.1:{port}/test");
        let r_ca = ca_http
            .request("GET", &url, &[], None, Duration::from_secs(5), &cancel)
            .await
            .unwrap();
        assert_eq!(r_ca.status, 200);
        assert!(
            ext_http
                .request("GET", &url, &[], None, Duration::from_secs(5), &cancel)
                .await
                .is_err(),
            "acme.caCert must NOT be trusted by external DNS-01/OCSP HTTP client"
        );
        let _ = srv_task.await;
    });
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn http01_host_normalization_and_dual_stack_bind_fallback() {
    assert_eq!(
        normalize_http01_host("EXAMPLE.COM.:80"),
        Some("example.com".to_owned())
    );
    assert_eq!(normalize_http01_host("[::1]:8080"), Some("::1".to_owned()));
    assert_eq!(
        normalize_http01_host("127.0.0.1:18080"),
        Some("127.0.0.1".to_owned())
    );
    assert_eq!(normalize_http01_host("[::1"), None);
    assert_eq!(normalize_http01_host(""), None);

    let (std_l, bound_addr) = bind_default_http01_port_on(0).unwrap();
    assert_ne!(bound_addr.port(), 0);
    drop(std_l);

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    rt.block_on(async {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let reg = Arc::new(Http01ChallengeRegistry::default());
        reg.insert(
            "tok-1".to_owned(),
            "app.example.test".to_owned(),
            "tok-1.thumb".to_owned(),
        );
        let stop = CancellationToken::new();
        let srv = tokio::spawn(serve_http01_listener(
            listener,
            SocketAddr::from((Ipv4Addr::LOCALHOST, port)),
            Arc::clone(&reg),
            stop.clone(),
        ));

        let send_http = |req: String| async move {
            let mut s = tokio::net::TcpStream::connect((Ipv4Addr::LOCALHOST, port))
                .await
                .unwrap();
            s.write_all(req.as_bytes()).await.unwrap();
            let mut out = String::new();
            s.read_to_string(&mut out).await.unwrap();
            out
        };

        let r_wrong_host = send_http(format!(
            "GET /.well-known/acme-challenge/tok-1 HTTP/1.1\r\nHost: wrong.test:{port}\r\nConnection: close\r\n\r\n"
        ))
        .await;
        assert!(r_wrong_host.starts_with("HTTP/1.1 404"), "{r_wrong_host}");

        let r_no_host = send_http(
            "GET /.well-known/acme-challenge/tok-1 HTTP/1.1\r\nConnection: close\r\n\r\n"
                .to_owned(),
        )
        .await;
        assert!(r_no_host.starts_with("HTTP/1.1 404"), "{r_no_host}");

        let r_ok = send_http(format!(
            "GET /.well-known/acme-challenge/tok-1 HTTP/1.1\r\nHost: APP.EXAMPLE.TEST.:{port}\r\nConnection: close\r\n\r\n"
        ))
        .await;
        assert!(r_ok.starts_with("HTTP/1.1 200 OK"), "{r_ok}");
        assert!(r_ok.ends_with("tok-1.thumb"), "{r_ok}");

        stop.cancel();
        let _ = srv.await;
    });
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "end-to-end mock ACME server test verifies ARI 409/500 backoff and shared dataDir renewal cutoff"
)]
fn ari_409_shared_datadir_cutoff_and_poll_backoff() {
    let mut meta = PersistedCertMetadataWire {
        provider_kind: "acme".to_owned(),
        issued_at_unix: 1000,
        expires_at_unix: 2000,
        domains_fingerprint: "fp1".to_owned(),
        ari_cert_id: Some("cid-1".to_owned()),
        ari_next_check_unix: None,
        ari_window_start_unix: None,
        ari_window_end_unix: None,
        ari_selected_renew_unix: Some(1500),
        ari_last_replaced_cert_id: None,
    };
    assert_eq!(unreplaced_ari_cert_id(&meta).as_deref(), Some("cid-1"));
    meta.ari_last_replaced_cert_id = Some("cid-1".to_owned());
    assert_eq!(unreplaced_ari_cert_id(&meta), None);

    // Runtime test for:
    // 1) ARI poll error preserves existing `ari_selected_renew_unix` & updates backoff;
    // 2) `409 alreadyReplaced` checks `data_dir` and adopts newer cert on disk cleanly.
    let dir = temp_test_dir("ari-409");
    let data_dir = dir.join("acme");
    std::fs::create_dir_all(&data_dir).unwrap();

    let ca_key = ManagedSigningKey::generate(CertKeyType::P256).unwrap();
    let (_, ca_pem) = build_ca_cert_with_gen_times(
        "ARI Test CA",
        &ca_key,
        "20200101000000Z",
        "20350101000000Z",
    );
    let ca = validate_and_load_local_ca_at(&ca_pem, ca_key.pem_str(), now_unix_secs()).unwrap();
    let now = now_unix_secs();
    let (cert1_der, key1) = sign_local_ca_leaf_at(
        &ca,
        "ari.example.test",
        86_400,
        CertKeyType::P256,
        &[SanEntry::Dns("ari.example.test".to_owned())],
        now,
    )
    .unwrap();
    let (cert2_der, key2) = sign_local_ca_leaf_at(
        &ca,
        "ari.example.test",
        86_400,
        CertKeyType::P256,
        &[SanEntry::Dns("ari.example.test".to_owned())],
        now,
    )
    .unwrap();
    let cid1 = compute_ari_cert_id(cert1_der.as_ref()).unwrap();
    let cid2 = compute_ari_cert_id(cert2_der.as_ref()).unwrap();
    assert_ne!(cid1, cid2);

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    rt.block_on(async move {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let base = format!("http://127.0.0.1:{port}");
        let acme_plan = NativeAcmePlan {
            domains: vec![AcmeIdentifierPlan::DnsExact("ari.example.test".to_owned())]
                .into_boxed_slice(),
            default_server_name: "ari.example.test".into(),
            ca: AcmeCaPlan::CustomUrl {
                directory_url: format!("{base}/dir").into(),
                origin: RemoteOrigin {
                    https: false,
                    host: "127.0.0.1".into(),
                    port,
                },
                is_loopback_http: true,
            },
            email: None,
            account_key: Some(TlsMaterial::Inline(
                ManagedSigningKey::generate(CertKeyType::P256)
                    .unwrap()
                    .pem_str()
                    .to_owned()
                    .into(),
            )),
            data_dir: data_dir.clone(),
            key_type: CertKeyType::P256,
            profile: "".into(),
            external_account: None,
            ocsp_stapling: false,
            ca_cert: None,
            detour: None,
            detour_index: None,
            domain_resolver: None,
            challenge: AcmeChallengePlan::Http01 {
                listen: vec![SocketAddr::from((Ipv4Addr::LOCALHOST, 0))].into_boxed_slice(),
                default_port_80: false,
            },
            detour_solely_self_dependent: false,
        };
        let fp = fingerprint_acme(&acme_plan);

        let cert2_pem = pem_encode("CERTIFICATE", cert2_der.as_ref());
        let key2_pem = key2.pem_str().to_owned();
        let (issued_at_unix, expires_at_unix) =
            crate::cert_crypto::cert_validity_unix(&cert2_der).expect("issued leaf dates");
        let meta2 = PersistedCertMetadataWire {
            provider_kind: "acme".to_owned(),
            issued_at_unix,
            expires_at_unix,
            domains_fingerprint: fp.clone(),
            ari_cert_id: Some(cid2.clone()),
            ari_next_check_unix: Some(now + 3600),
            ari_window_start_unix: None,
            ari_window_end_unix: None,
            ari_selected_renew_unix: Some(now + 40_000),
            ari_last_replaced_cert_id: None,
        };

        let meta1 = PersistedCertMetadataWire {
            provider_kind: "acme".to_owned(),
            issued_at_unix: now.saturating_sub(1000),
            expires_at_unix: now + 86_400,
            domains_fingerprint: fp,
            ari_cert_id: Some(cid1.clone()),
            ari_next_check_unix: Some(0),
            ari_window_start_unix: None,
            ari_window_end_unix: None,
            ari_selected_renew_unix: Some(now + 20_000),
            ari_last_replaced_cert_id: None,
        };
        let slot = Arc::new(DynamicCertSlot::new("ari-p".into(), false));
        slot.set_certified_key(
            CertifiedKey::new(vec![cert1_der], key1.to_rustls_signing_key().unwrap()),
            meta1,
            &test_live_reload(),
        );

        let ari_calls = Arc::new(AtomicUsize::new(0));
        let order_calls = Arc::new(AtomicUsize::new(0));
        let ari_calls_srv = Arc::clone(&ari_calls);
        let order_calls_srv = Arc::clone(&order_calls);
        let srv_stop = CancellationToken::new();
        let stop_srv = srv_stop.clone();
        let data_dir_srv = data_dir.clone();

        let srv = tokio::spawn(async move {
            let mut nonce = 0u64;
            loop {
                let accepted = tokio::select! {
                    biased;
                    () = stop_srv.cancelled() => break,
                    res = listener.accept() => res,
                };
                let Ok((mut s, _)) = accepted else { break };
                let mut buf = vec![0u8; 8192];
                let n = s.read(&mut buf).await.unwrap_or(0);
                if n == 0 {
                    continue;
                }
                let req = String::from_utf8_lossy(&buf[..n]);
                let line = req.lines().next().unwrap_or("");
                let path = line.split_whitespace().nth(1).unwrap_or("");
                nonce += 1;
                let (st, extra, body) = if path == "/dir" {
                    (
                        "200 OK",
                        String::new(),
                        format!(
                            r#"{{"newNonce":"{base}/nonce","newAccount":"{base}/acc","newOrder":"{base}/order","renewalInfo":"{base}/ari"}}"#
                        ),
                    )
                } else if path == "/nonce" {
                    ("204 No Content", format!("Replay-Nonce: {nonce:016x}\r\n"), String::new())
                } else if path == "/acc" {
                    (
                        "201 Created",
                        format!("Location: {base}/acct/1\r\nReplay-Nonce: {nonce:016x}\r\n"),
                        r#"{"status":"valid"}"#.to_owned(),
                    )
                } else if path.starts_with("/ari/") {
                    ari_calls_srv.fetch_add(1, Ordering::Relaxed);
                    ("500 Internal Server Error", String::new(), "oops".to_owned())
                } else if path == "/order" {
                    order_calls_srv.fetch_add(1, Ordering::Relaxed);
                    persist_issued_cert(&data_dir_srv, &cert2_pem, &key2_pem, &meta2).unwrap();
                    (
                        "409 Conflict",
                        format!("Replay-Nonce: {nonce:016x}\r\n"),
                        r#"{"type":"urn:ietf:params:acme:error:alreadyReplaced"}"#.to_owned(),
                    )
                } else {
                    ("404 Not Found", String::new(), String::new())
                };
                let resp = format!(
                    "HTTP/1.1 {st}\r\n{extra}Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = s.write_all(resp.as_bytes()).await;
            }
        });

        let live = test_live_reload();
        let reg = Arc::new(CertificateProviderRegistry {
            providers: HashMap::new(),
            http01: Arc::new(Http01ChallengeRegistry::default()),
            alpn01: Arc::new(TlsAlpn01Coordinator::default()),
        });
        let platform = weneed_platform_net::PlatformNetwork::new(
            Arc::new(weneed_platform_net::AllowAllSocketPolicy),
            weneed_platform_net::PlatformNetworkCoverage::all(),
        );
        let client = CertHttpClient {
            platform,
            live_reload: Some(Arc::clone(&live)),
            transport: None,
            detour_index: None,
            domain_resolver: None,
            user_agent: "test".into(),
            trust: CertHttpTrust::Default,
        };
        let acct_key = ManagedSigningKey::generate(CertKeyType::P256).unwrap();

        // Phase 1: ARI 500 error backs off `ari_next_check_unix` and preserves `ari_selected_renew_unix`.
        let w1_stop = CancellationToken::new();
        let worker1 = tokio::spawn(run_acme_provider_worker(
            PreparedAcmeMeta {
                tag: "ari-p".into(),
                plan: acme_plan.clone(),
                slot: Arc::clone(&slot),
                trust: CertHttpTrust::Default,
                initial_account_key: Some(acct_key.clone()),
            },
            client.clone(),
            client.clone(),
            Arc::clone(&reg),
            Arc::clone(&live),
            None,
            w1_stop.clone(),
        ));
        let d1 = Instant::now() + Duration::from_secs(5);
        loop {
            let backed_off = slot
                .meta
                .read()
                .unwrap()
                .as_ref()
                .and_then(|m| m.ari_next_check_unix)
                .is_some_and(|t| t > now + 30);
            if backed_off || Instant::now() >= d1 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        w1_stop.cancel();
        let _ = worker1.await;
        assert_eq!(ari_calls.load(Ordering::Relaxed), 1);
        assert_eq!(
            slot.meta.read().unwrap().as_ref().and_then(|m| m.ari_selected_renew_unix),
            Some(now + 20_000)
        );

        // Phase 2: Due ARI renewal hits 409 alreadyReplaced -> checks dataDir & adopts cid2 cleanly.
        {
            let mut g = slot.meta.write().unwrap();
            if let Some(m) = g.as_mut() {
                m.ari_selected_renew_unix = Some(1);
            }
        }
        let w2_stop = CancellationToken::new();
        let worker2 = tokio::spawn(run_acme_provider_worker(
            PreparedAcmeMeta {
                tag: "ari-p".into(),
                plan: acme_plan,
                slot: Arc::clone(&slot),
                trust: CertHttpTrust::Default,
                initial_account_key: Some(acct_key),
            },
            client.clone(),
            client,
            reg,
            live,
            None,
            w2_stop.clone(),
        ));
        let d2 = Instant::now() + Duration::from_secs(5);
        loop {
            let got_cid2 = slot
                .meta
                .read()
                .unwrap()
                .as_ref()
                .and_then(|m| m.ari_cert_id.clone())
                == Some(cid2.clone());
            if got_cid2 || Instant::now() >= d2 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert_eq!(order_calls.load(Ordering::Relaxed), 1);
        assert_eq!(
            slot.meta
                .read()
                .unwrap()
                .as_ref()
                .and_then(|m| m.ari_cert_id.clone()),
            Some(cid2)
        );
        w2_stop.cancel();
        srv_stop.cancel();
        let _ = tokio::join!(worker2, srv);
    });
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn local_ca_expiry_dns_sni_only_and_singleflight_dos_guards() {
    let ca_key = ManagedSigningKey::generate(CertKeyType::P256).unwrap();
    let (_, expired_ca_pem) = build_ca_cert_with_gen_times(
        "Expired CA",
        &ca_key,
        "20200101000000Z",
        "20210101000000Z",
    );
    let err_exp = validate_and_load_local_ca_at(
        &expired_ca_pem,
        ca_key.pem_str(),
        now_unix_secs(),
    )
    .err()
    .unwrap();
    assert!(err_exp.contains("expired"), "{err_exp}");

    let (_, valid_ca_pem) = build_ca_cert_with_gen_times(
        "Valid CA",
        &ca_key,
        "20200101000000Z",
        "20350101000000Z",
    );
    let state = Arc::new(
        LocalCaProviderState::new(
            NativeLocalCaPlan {
                ca_cert: TlsMaterial::Inline(valid_ca_pem.into()),
                ca_key: TlsMaterial::Inline(ca_key.pem_str().to_owned().into()),
                auto_reload: false,
                include_ca_in_chain: false,
                validity_secs: 3600,
                allowed_domains: None,
                max_cached_certs: 128,
            },
            Arc::new(weneed_platform_net::NtpClock::new(false)),
        )
        .unwrap(),
    );

    let peer_ok = Some(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10)));
    for bad in [
        None,
        Some(""),
        Some("127.0.0.1"),
        Some("::1"),
        Some("[::1]"),
        Some("2130706433"),
        Some("bad host.test"),
        Some("a..b.test"),
        Some("*.corp.test"),
        Some("-bad.corp.test"),
    ] {
        assert!(
            state
                .resolve(bad, peer_ok, Some(IpAddr::V4(Ipv4Addr::LOCALHOST)))
                .is_none(),
            "expected rejection for SNI {bad:?}"
        );
    }
    assert_eq!(state.sign_invocations(), 0);

    let mut providers = HashMap::new();
    providers.insert("lca".into(), ProviderBackendEntry::LocalCa(Arc::clone(&state)));
    let reg = CertificateProviderRegistry {
        providers,
        http01: Arc::new(Http01ChallengeRegistry::default()),
        alpn01: Arc::new(TlsAlpn01Coordinator::default()),
    };
    assert!(reg.fallback_provider("lca", peer_ok).is_none());
    assert!(reg.provider_current_leaf("lca").is_none());

    // 20-thread concurrent singleflight for same uncached SNI -> exactly 1 leaf signed.
    let n = 20usize;
    let barrier = Arc::new(std::sync::Barrier::new(n));
    let mut joins = Vec::with_capacity(n);
    for i in 0..n {
        let st = Arc::clone(&state);
        let b = Arc::clone(&barrier);
        joins.push(std::thread::spawn(move || {
            b.wait();
            let ip = IpAddr::V4(Ipv4Addr::new(198, 51, 100, u8::try_from(i + 1).unwrap()));
            st.resolve(Some("sf.corp.test"), Some(ip), None)
                .unwrap()
                .cert[0]
                .as_ref()
                .to_vec()
        }));
    }
    let certs: Vec<Vec<u8>> = joins.into_iter().map(|j| j.join().unwrap()).collect();
    for c in &certs[1..] {
        assert_eq!(c, &certs[0]);
    }
    assert_eq!(state.sign_invocations(), 1);

    // Single-IP rate limiting rejects once `LOCAL_CA_RATE_LIMIT_MAX_PER_IP` is exceeded.
    let flood_ip = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 9));
    for i in 0..LOCAL_CA_RATE_LIMIT_MAX_PER_IP {
        assert!(
            state
                .resolve(Some(&format!("ok-{i}.corp.test")), Some(flood_ip), None)
                .is_some()
        );
    }
    assert!(
        state
            .resolve(Some("over-limit.corp.test"), Some(flood_ip), None)
            .is_none()
    );
}

#[test]
fn cloudflare_origin_ca_renew_at_respects_min_of_30d_and_one_third_lifetime() {
    use super::workers::cloudflare_origin_ca_renew_at;

    const DAY: u64 = 86_400;
    let issued = 1_800_000_000u64;

    // 7-day short cert: remaining threshold is 7/3 days (~2.33d), NOT 60s spin.
    let exp_7d = issued + 7 * DAY;
    let renew_7d = cloudflare_origin_ca_renew_at(issued, exp_7d);
    assert_eq!(renew_7d, issued + (7 * DAY * 2) / 3);
    assert!(renew_7d > issued + 4 * DAY);

    // 30-day cert: remaining threshold is 10 days (renew at day 20), NOT 60s spin.
    let exp_30d = issued + 30 * DAY;
    assert_eq!(
        cloudflare_origin_ca_renew_at(issued, exp_30d),
        issued + 20 * DAY
    );

    // 90-day cert: boundary where 1/3 lifetime == 30 days (renew at day 60).
    let exp_90d = issued + 90 * DAY;
    assert_eq!(
        cloudflare_origin_ca_renew_at(issued, exp_90d),
        issued + 60 * DAY
    );

    // 15-year cert (5475 days): renew 30 days before expiry, NOT 5 years early.
    let exp_fifteen_years = issued + 5475 * DAY;
    assert_eq!(
        cloudflare_origin_ca_renew_at(issued, exp_fifteen_years),
        exp_fifteen_years - 30 * DAY
    );

    // Degenerate/ultra-short cert still respects the 60s minimum floor.
    assert_eq!(
        cloudflare_origin_ca_renew_at(issued, issued + 30),
        issued + 60
    );
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "end-to-end SNI precedence test verifies exact > wildcard > localCa certificate matching"
)]
fn multi_server_cert_resolver_enforces_exact_over_wildcard_over_local_ca() {
    use crate::cert_crypto::{
        SanEntry, now_unix_secs, sign_local_ca_leaf_at, validate_and_load_local_ca_at,
    };
    use crate::live_reload::enter_prepare_scope;
    use crate::raw_tls_config::{
        CertMatchRank, cert_match_rank, enter_tls_handshake_addrs, prepared_server,
    };
    use weneed_config_adapter::{StreamSecurityPlan, parse_native_config_json};

    let now = now_unix_secs();
    let ca_key = ManagedSigningKey::generate(CertKeyType::P256).unwrap();
    let (ca_der, ca_pem) = build_ca_cert_with_gen_times(
        "Priority Test CA",
        &ca_key,
        "20200101000000Z",
        "20350101000000Z",
    );
    let validated_ca = validate_and_load_local_ca_at(&ca_pem, ca_key.pem_str(), now).unwrap();

    // Mint 3 certs:
    // 1. Broad wildcard *.example.com
    let (wc_broad_der, wc_broad_key) = sign_local_ca_leaf_at(
        &validated_ca,
        "*.example.com",
        3600,
        CertKeyType::P256,
        &[SanEntry::Dns("*.example.com".to_owned())],
        now,
    )
    .unwrap();
    // 2. Narrower wildcard *.sub.example.com
    let (wc_narrow_der, wc_narrow_key) = sign_local_ca_leaf_at(
        &validated_ca,
        "*.sub.example.com",
        3600,
        CertKeyType::P256,
        &[SanEntry::Dns("*.sub.example.com".to_owned())],
        now,
    )
    .unwrap();
    // 3. Exact leaf a.example.com (also carries *.example.com first in SAN to verify full SAN scan)
    let (exact_der, exact_key) = sign_local_ca_leaf_at(
        &validated_ca,
        "a.example.com",
        3600,
        CertKeyType::P256,
        &[
            SanEntry::Dns("*.example.com".to_owned()),
            SanEntry::Dns("a.example.com".to_owned()),
        ],
        now,
    )
    .unwrap();

    // Direct rank verification: multi-SAN cert with wildcard before exact ranks as Exact.
    assert_eq!(
        cert_match_rank(exact_der.as_ref(), Some("a.example.com"), None),
        Some(CertMatchRank::Exact)
    );
    assert_eq!(
        cert_match_rank(wc_broad_der.as_ref(), Some("b.example.com"), None),
        Some(CertMatchRank::Wildcard("example.com".len()))
    );
    assert_eq!(
        cert_match_rank(wc_narrow_der.as_ref(), Some("x.sub.example.com"), None),
        Some(CertMatchRank::Wildcard("sub.example.com".len()))
    );
    assert!(
        cert_match_rank(wc_narrow_der.as_ref(), Some("x.sub.example.com"), None)
            > cert_match_rank(wc_broad_der.as_ref(), Some("b.example.com"), None)
    );

    // Local CA provider (intentionally declared FIRST in certificates[]).
    let lca_state = Arc::new(
        LocalCaProviderState::new(
            NativeLocalCaPlan {
                ca_cert: TlsMaterial::Inline(ca_pem.clone().into()),
                ca_key: TlsMaterial::Inline(ca_key.pem_str().to_owned().into()),
                auto_reload: false,
                include_ca_in_chain: false,
                validity_secs: 3600,
                allowed_domains: None,
                max_cached_certs: 32,
            },
            Arc::new(weneed_platform_net::NtpClock::new(false)),
        )
        .unwrap(),
    );

    let mut providers = HashMap::new();
    providers.insert("lca".into(), ProviderBackendEntry::LocalCa(Arc::clone(&lca_state)));
    let cert_reg = Arc::new(CertificateProviderRegistry {
        providers,
        http01: Arc::new(Http01ChallengeRegistry::default()),
        alpn01: Arc::new(TlsAlpn01Coordinator::default()),
    });
    let live_reg = test_live_reload();
    live_reg.set_cert_backend(cert_reg);

    // Parse real native JSON config with worst-first declaration order:
    // [localCa, *.example.com, *.sub.example.com, a.example.com]
    let wc_broad_pem = pem_encode("CERTIFICATE", wc_broad_der.as_ref());
    let wc_narrow_pem = pem_encode("CERTIFICATE", wc_narrow_der.as_ref());
    let exact_pem = pem_encode("CERTIFICATE", exact_der.as_ref());
    let cfg_json = format!(
        r#"{{
            "general": {{"schema": {{"major": 1, "minor": 0}}}},
            "certificates": [{{
                "tag": "lca",
                "type": "localCa",
                "settings": {{
                    "caCert": {ca_pem_j},
                    "caKey": {ca_key_j}
                }}
            }}],
            "inbound": [{{
                "tag": "in-tls",
                "protocol": "vless",
                "listen": {{"address": "127.0.0.1", "port": 18443}},
                "security": {{
                    "type": "tls",
                    "settings": {{
                        "rejectUnknownSni": true,
                        "certificates": [
                            {{"provider": "lca"}},
                            {{"cert": {wc_broad_pem_j}, "key": {wc_broad_key_j}}},
                            {{"cert": {wc_narrow_pem_j}, "key": {wc_narrow_key_j}}},
                            {{"cert": {exact_pem_j}, "key": {exact_key_j}}}
                        ]
                    }}
                }},
                "settings": {{"users": [{{"uuid": "11111111-1111-4111-8111-111111111111"}}]}}
            }}],
            "outbound": [{{"tag": "direct", "protocol": "direct"}}],
            "route": {{"final": "direct"}}
        }}"#,
        ca_pem_j = serde_json_str(&ca_pem),
        ca_key_j = serde_json_str(ca_key.pem_str()),
        wc_broad_pem_j = serde_json_str(&wc_broad_pem),
        wc_broad_key_j = serde_json_str(wc_broad_key.pem_str()),
        wc_narrow_pem_j = serde_json_str(&wc_narrow_pem),
        wc_narrow_key_j = serde_json_str(wc_narrow_key.pem_str()),
        exact_pem_j = serde_json_str(&exact_pem),
        exact_key_j = serde_json_str(exact_key.pem_str()),
    );
    let parsed_cfg = parse_native_config_json(&cfg_json).unwrap();
    let StreamSecurityPlan::Tls(tls_plan) = parsed_cfg.inbounds()[0].stream().unwrap().security() else {
        panic!("expected TLS inbound");
    };
    let server_plan = tls_plan.raw_server().unwrap();

    let _reg_guard = enter_prepare_scope(&live_reg);
    let server_cfg = prepared_server(server_plan).unwrap();

    let handshake_selected_leaf = |sni: &str| -> Vec<u8> {
        let _addr_guard = enter_tls_handshake_addrs(
            Some(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 7))),
            Some(IpAddr::V4(Ipv4Addr::LOCALHOST)),
        );
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let mut roots = rustls::RootCertStore::empty();
        roots.add(ca_der.clone()).unwrap();
        let client_cfg = Arc::new(
            rustls::ClientConfig::builder_with_provider(provider)
                .with_safe_default_protocol_versions()
                .unwrap()
                .with_root_certificates(roots)
                .with_no_client_auth(),
        );
        let mut client = rustls::ClientConnection::new(
            client_cfg,
            rustls::pki_types::ServerName::try_from(sni.to_owned()).unwrap(),
        )
        .unwrap();
        let mut server = rustls::ServerConnection::new(Arc::clone(&server_cfg)).unwrap();
        let mut c2s = Vec::new();
        let mut s2c = Vec::new();
        for _ in 0..8 {
            c2s.clear();
            while client.wants_write() {
                client.write_tls(&mut c2s).unwrap();
            }
            if !c2s.is_empty() {
                server.read_tls(&mut c2s.as_slice()).unwrap();
                server.process_new_packets().unwrap();
            }
            s2c.clear();
            while server.wants_write() {
                server.write_tls(&mut s2c).unwrap();
            }
            if !s2c.is_empty() {
                client.read_tls(&mut s2c.as_slice()).unwrap();
                client.process_new_packets().unwrap();
            }
            if !client.is_handshaking() && !server.is_handshaking() {
                break;
            }
        }
        assert!(!client.is_handshaking() && !server.is_handshaking());
        client.peer_certificates().unwrap()[0].as_ref().to_vec()
    };

    // 1. Exact domain wins over wildcard AND over preceding localCa (0 localCa signings!).
    assert_eq!(handshake_selected_leaf("a.example.com"), exact_der.as_ref());
    assert_eq!(lca_state.sign_invocations(), 0);

    // 2. Longer wildcard *.sub.example.com wins over shorter *.example.com AND localCa.
    assert_eq!(
        handshake_selected_leaf("api.sub.example.com"),
        wc_narrow_der.as_ref()
    );
    assert_eq!(lca_state.sign_invocations(), 0);

    // 3. Broad wildcard *.example.com wins over preceding localCa.
    assert_eq!(
        handshake_selected_leaf("other.example.com"),
        wc_broad_der.as_ref()
    );
    assert_eq!(lca_state.sign_invocations(), 0);

    // 4. Unmatched domain falls through to localCa dynamic signing.
    let dyn_leaf = handshake_selected_leaf("dynamic.unmatched.test");
    assert_eq!(lca_state.sign_invocations(), 1);
    assert_eq!(
        cert_match_rank(&dyn_leaf, Some("dynamic.unmatched.test"), None),
        Some(CertMatchRank::Exact)
    );
}

fn serde_json_str(value: &str) -> String {
    let mut out = String::with_capacity(value.len() + 2);
    weneed_platform_net::log_runtime::push_json_str(&mut out, value);
    out
}

#[test]
fn acme_ari_retry_after_parses_delay_seconds_and_http_dates() {
    use crate::cert_crypto::{parse_http_date_secs, parse_retry_after_secs};

    // Classic RFC 9110 §5.6.7 test vector: Sun, 06 Nov 1994 08:49:37 GMT == 784111777
    assert_eq!(
        parse_http_date_secs("Sun, 06 Nov 1994 08:49:37 GMT").unwrap(),
        784_111_777
    );
    assert_eq!(
        parse_http_date_secs("Sunday, 06-Nov-94 08:49:37 GMT").unwrap(),
        784_111_777
    );
    assert_eq!(
        parse_http_date_secs("Sun Nov  6 08:49:37 1994").unwrap(),
        784_111_777
    );

    // Leap year valid vs non-leap year rejected.
    assert!(parse_http_date_secs("Thu, 29 Feb 2024 12:00:00 GMT").is_ok());
    assert!(parse_http_date_secs("Fri, 29 Feb 2025 12:00:00 GMT").is_err());

    // Delay-seconds and HTTP-date Retry-After computation.
    let now = 784_111_000u64;
    assert_eq!(parse_retry_after_secs("3600", now), Some(3600));
    assert_eq!(parse_retry_after_secs("  120  ", now), Some(120));
    assert_eq!(
        parse_retry_after_secs("Sun, 06 Nov 1994 08:49:37 GMT", now),
        Some(777)
    );
    assert_eq!(
        parse_retry_after_secs("Sun, 06 Nov 1994 08:49:37 GMT", 784_112_000),
        Some(0)
    );
    assert_eq!(parse_retry_after_secs("", now), None);
    assert_eq!(parse_retry_after_secs("not-a-date", now), None);
    assert_eq!(parse_retry_after_secs("-10", now), None);
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "end-to-end test verifies persisted ACME account thumbprint validation and clean rebuild on mismatch"
)]
fn acme_account_reuse_verifies_key_thumbprint_and_rebuilds_on_mismatch() {
    use super::PreparedAcmeMeta;
    use super::acme::{can_reuse_persisted_acme_account, ensure_acme_account};
    use weneed_config_adapter::{
        AcmeCaPlan, AcmeChallengePlan, AcmeDirectoryWire, AcmeIdentifierPlan, NativeAcmePlan,
        PersistedAcmeAccountWire, parse_persisted_acme_account_json,
    };

    let key_a = ManagedSigningKey::generate(CertKeyType::P256).unwrap();
    let key_b = ManagedSigningKey::generate(CertKeyType::P256).unwrap();
    let tp_a = key_a.jwk_thumbprint_b64url();
    let tp_b = key_b.jwk_thumbprint_b64url();
    assert_ne!(tp_a, tp_b);

    let dir_url = "http://127.0.0.1:1/acme/new-acct";
    let matching = PersistedAcmeAccountWire {
        account_url: "http://127.0.0.1:1/acme/acct/1".to_owned(),
        directory_url: dir_url.to_owned(),
        key_type: "P256".to_owned(),
        key_thumbprint: Some(tp_a.clone()),
    };
    assert!(can_reuse_persisted_acme_account(&matching, dir_url, &tp_a));
    // Negative: different key thumbprint -> reject reuse.
    assert!(!can_reuse_persisted_acme_account(&matching, dir_url, &tp_b));
    // Negative: different directory -> reject reuse.
    assert!(!can_reuse_persisted_acme_account(
        &matching,
        "http://127.0.0.1:1/other",
        &tp_a
    ));
    // Negative: legacy account.json missing key_thumbprint -> reject reuse and re-verify.
    let legacy = PersistedAcmeAccountWire {
        key_thumbprint: None,
        ..matching.clone()
    };
    assert!(!can_reuse_persisted_acme_account(&legacy, dir_url, &tp_a));

    // Full loopback mock ACME test: verify reuse vs rebuild on accountKey switch.
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    rt.block_on(async {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let new_acct_hits = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let hits_srv = Arc::clone(&new_acct_hits);
        let server_task = tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                let mut buf = vec![0u8; 8192];
                let n = sock.read(&mut buf).await.unwrap_or(0);
                if n == 0 {
                    continue;
                }
                let req = String::from_utf8_lossy(&buf[..n]);
                if req.starts_with("HEAD /new-nonce") {
                    let resp = "HTTP/1.1 200 OK\r\nReplay-Nonce: test-nonce-1\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
                    let _ = sock.write_all(resp.as_bytes()).await;
                } else if req.starts_with("POST /new-acct") {
                    let count = hits_srv.fetch_add(1, std::sync::atomic::Ordering::SeqCst) + 1;
                    let body = r#"{"status":"valid"}"#;
                    let resp = format!(
                        "HTTP/1.1 201 Created\r\nReplay-Nonce: {count:016x}\r\nLocation: http://{addr}/acct/{count}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = sock.write_all(resp.as_bytes()).await;
                } else {
                    let _ = sock.write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").await;
                }
            }
        });

        let tmp = temp_test_dir("acme-acct-key");
        let dir = AcmeDirectoryWire {
            new_nonce: format!("http://{addr}/new-nonce"),
            new_account: format!("http://{addr}/new-acct"),
            new_order: format!("http://{addr}/new-order"),
            renewal_info: None,
            meta: None,
        };
        let platform = weneed_platform_net::PlatformNetwork::new(
            Arc::new(weneed_platform_net::AllowAllSocketPolicy),
            weneed_platform_net::PlatformNetworkCoverage::all(),
        );
        let http = CertHttpClient {
            platform,
            live_reload: None,
            transport: None,
            detour_index: None,
            domain_resolver: None,
            user_agent: "weneed-test".into(),
            trust: CertHttpTrust::Default,
        };
        let stop = CancellationToken::new();
        let make_meta = |explicit_key: ManagedSigningKey| PreparedAcmeMeta {
            tag: "acme-test".into(),
            plan: NativeAcmePlan {
                ca: AcmeCaPlan::CustomUrl {
                    directory_url: format!("http://{addr}/dir").into(),
                    origin: RemoteOrigin {
                        https: false,
                        host: "127.0.0.1".into(),
                        port: addr.port(),
                    },
                    is_loopback_http: true,
                },
                domains: vec![AcmeIdentifierPlan::DnsExact("example.test".to_owned())].into_boxed_slice(),
                default_server_name: "example.test".into(),
                email: Some("ops@example.test".into()),
                account_key: None,
                data_dir: tmp.clone(),
                key_type: CertKeyType::P256,
                profile: "classic".into(),
                challenge: AcmeChallengePlan::Http01 {
                    listen: Box::new([]),
                    default_port_80: false,
                },
                external_account: None,
                ocsp_stapling: false,
                ca_cert: None,
                detour: None,
                detour_index: None,
                domain_resolver: None,
                detour_solely_self_dependent: false,
            },
            slot: Arc::new(DynamicCertSlot::new("acme-test".into(), false)),
            trust: CertHttpTrust::Default,
            initial_account_key: Some(explicit_key),
        };

        // 1. First registration with key_a -> hits /new-acct once, writes key_thumbprint(key_a).
        let meta_a = make_meta(key_a.clone());
        let (_, url1) = ensure_acme_account(&meta_a, &http, &http, &dir, None, &stop)
            .await
            .unwrap();
        assert_eq!(url1, format!("http://{addr}/acct/1"));
        assert_eq!(new_acct_hits.load(std::sync::atomic::Ordering::SeqCst), 1);
        let persisted_a = parse_persisted_acme_account_json(
            &std::fs::read_to_string(tmp.join("account.json")).unwrap(),
        )
        .unwrap();
        assert_eq!(persisted_a.key_thumbprint.as_deref(), Some(tp_a.as_str()));

        // 2. Second call with same key_a -> reuses account.json without hitting /new-acct!
        let (_, url2) = ensure_acme_account(&meta_a, &http, &http, &dir, None, &stop)
            .await
            .unwrap();
        assert_eq!(url2, url1);
        assert_eq!(new_acct_hits.load(std::sync::atomic::Ordering::SeqCst), 1);

        // 3. Switch to key_b -> detects accountKey thumbprint mismatch, re-registers, updates account.json!
        let meta_b = make_meta(key_b.clone());
        let (_, url3) = ensure_acme_account(&meta_b, &http, &http, &dir, None, &stop)
            .await
            .unwrap();
        assert_eq!(url3, format!("http://{addr}/acct/2"));
        assert_eq!(new_acct_hits.load(std::sync::atomic::Ordering::SeqCst), 2);
        let persisted_b = parse_persisted_acme_account_json(
            &std::fs::read_to_string(tmp.join("account.json")).unwrap(),
        )
        .unwrap();
        assert_eq!(persisted_b.key_thumbprint.as_deref(), Some(tp_b.as_str()));
        assert_eq!(persisted_b.account_url, url3);

        server_task.abort();
        let _ = std::fs::remove_dir_all(&tmp);
    });
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "mock ACME preflight test covers required EAB fail-closed, configured EAB, imported accountKey, and non-required directory cases"
)]
fn acme_directory_external_account_required_local_preflight() {
    use super::PreparedAcmeMeta;
    use super::acme::ensure_acme_account;
    use weneed_config_adapter::{
        AcmeCaPlan, AcmeChallengePlan, AcmeDirectoryMetaWire, AcmeDirectoryWire, AcmeEabPlan,
        AcmeIdentifierPlan, NativeAcmePlan, RedactedSecret,
    };

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    rt.block_on(async {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let http_hits = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let hits_srv = Arc::clone(&http_hits);
        let server_task = tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                let mut buf = vec![0u8; 8192];
                let n = sock.read(&mut buf).await.unwrap_or(0);
                if n == 0 {
                    continue;
                }
                let count = hits_srv.fetch_add(1, std::sync::atomic::Ordering::SeqCst) + 1;
                let req = String::from_utf8_lossy(&buf[..n]);
                if req.starts_with("HEAD /new-nonce") {
                    let resp = "HTTP/1.1 200 OK\r\nReplay-Nonce: preflight-nonceA\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
                    let _ = sock.write_all(resp.as_bytes()).await;
                } else if req.starts_with("POST /new-acct") {
                    let body = r#"{"status":"valid"}"#;
                    let resp = format!(
                        "HTTP/1.1 201 Created\r\nReplay-Nonce: {count:016x}\r\nLocation: http://{addr}/acct/{count}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = sock.write_all(resp.as_bytes()).await;
                } else {
                    let _ = sock.write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").await;
                }
            }
        });

        let platform = weneed_platform_net::PlatformNetwork::new(
            Arc::new(weneed_platform_net::AllowAllSocketPolicy),
            weneed_platform_net::PlatformNetworkCoverage::all(),
        );
        let http = CertHttpClient {
            platform,
            live_reload: None,
            transport: None,
            detour_index: None,
            domain_resolver: None,
            user_agent: "weneed-test".into(),
            trust: CertHttpTrust::Default,
        };
        let stop = CancellationToken::new();

        let make_dir = |eab_required: Option<bool>| AcmeDirectoryWire {
            new_nonce: format!("http://{addr}/new-nonce"),
            new_account: format!("http://{addr}/new-acct"),
            new_order: format!("http://{addr}/new-order"),
            renewal_info: None,
            meta: Some(AcmeDirectoryMetaWire {
                external_account_required: eab_required,
            }),
        };

        let make_meta =
            |data_dir: std::path::PathBuf, eab: Option<AcmeEabPlan>, key: Option<ManagedSigningKey>| {
                PreparedAcmeMeta {
                    tag: "acme-eab-test".into(),
                    plan: NativeAcmePlan {
                        ca: AcmeCaPlan::CustomUrl {
                            directory_url: format!("http://{addr}/dir").into(),
                            origin: RemoteOrigin {
                                https: false,
                                host: "127.0.0.1".into(),
                                port: addr.port(),
                            },
                            is_loopback_http: true,
                        },
                        domains: vec![AcmeIdentifierPlan::DnsExact("eab.example.test".to_owned())]
                            .into_boxed_slice(),
                        default_server_name: "eab.example.test".into(),
                        email: Some("ops@example.test".into()),
                        account_key: None,
                        data_dir,
                        key_type: CertKeyType::P256,
                        profile: "classic".into(),
                        challenge: AcmeChallengePlan::Http01 {
                            listen: Box::new([]),
                            default_port_80: false,
                        },
                        external_account: eab,
                        ocsp_stapling: false,
                        ca_cert: None,
                        detour: None,
                        detour_index: None,
                        domain_resolver: None,
                        detour_solely_self_dependent: false,
                    },
                    slot: Arc::new(DynamicCertSlot::new("acme-eab-test".into(), false)),
                    trust: CertHttpTrust::Default,
                    initial_account_key: key,
                }
            };

        // 1. Negative: externalAccountRequired=true, no externalAccount, no imported accountKey
        //    -> must fail locally BEFORE hitting /new-nonce or /new-acct.
        let tmp_fail = temp_test_dir("acme-eab-fail");
        let meta_fail = make_meta(tmp_fail.clone(), None, None);
        let err = ensure_acme_account(&meta_fail, &http, &http, &make_dir(Some(true)), None, &stop)
            .await
            .unwrap_err();
        assert!(
            err.contains("externalAccountRequired"),
            "expected diagnostic mentioning externalAccountRequired, got: {err}"
        );
        assert_eq!(
            http_hits.load(std::sync::atomic::Ordering::SeqCst),
            0,
            "local preflight must not contact ACME server when EAB is missing"
        );

        // 2. Positive: externalAccountRequired=true with configured externalAccount -> succeeds.
        let tmp_eab = temp_test_dir("acme-eab-ok");
        let eab = AcmeEabPlan {
            key_id: "kid-123".into(),
            mac_key: RedactedSecret::new("c2VjcmV0LWtleS1mb3ItZWFibWFj".to_owned()),
        };
        let meta_eab = make_meta(tmp_eab.clone(), Some(eab), None);
        let (_, acct_url) =
            ensure_acme_account(&meta_eab, &http, &http, &make_dir(Some(true)), None, &stop)
                .await
                .unwrap();
        assert!(acct_url.starts_with(&format!("http://{addr}/acct/")));
        assert!(http_hits.load(std::sync::atomic::Ordering::SeqCst) >= 2);

        // 3. Positive: externalAccountRequired=true with imported accountKey (stateless reuse) -> succeeds.
        let tmp_imported = temp_test_dir("acme-eab-imported");
        let imported_key = ManagedSigningKey::generate(CertKeyType::P256).unwrap();
        let meta_imported = make_meta(tmp_imported.clone(), None, Some(imported_key));
        let (_, imported_url) =
            ensure_acme_account(&meta_imported, &http, &http, &make_dir(Some(true)), None, &stop)
                .await
                .unwrap();
        assert!(imported_url.starts_with(&format!("http://{addr}/acct/")));

        // 4. Positive: externalAccountRequired=false without externalAccount -> succeeds.
        let tmp_opt = temp_test_dir("acme-eab-false");
        let meta_opt = make_meta(tmp_opt.clone(), None, None);
        let (_, opt_url) =
            ensure_acme_account(&meta_opt, &http, &http, &make_dir(Some(false)), None, &stop)
                .await
                .unwrap();
        assert!(opt_url.starts_with(&format!("http://{addr}/acct/")));

        server_task.abort();
        let _ = std::fs::remove_dir_all(&tmp_fail);
        let _ = std::fs::remove_dir_all(&tmp_eab);
        let _ = std::fs::remove_dir_all(&tmp_imported);
        let _ = std::fs::remove_dir_all(&tmp_opt);
    });
}

#[test]
fn acme_new_order_replaces_only_sent_when_directory_supports_ari() {
    use super::acme::build_acme_new_order_payload;
    use weneed_config_adapter::{AcmeDirectoryWire, AcmeIdentifierPlan};

    let domains = vec![AcmeIdentifierPlan::DnsExact("ari.example.test".to_owned())];
    let non_ari_dir = AcmeDirectoryWire {
        new_nonce: "https://ca.example/nonce".to_owned(),
        new_account: "https://ca.example/acct".to_owned(),
        new_order: "https://ca.example/order".to_owned(),
        renewal_info: None,
        meta: None,
    };
    let ari_dir = AcmeDirectoryWire {
        renewal_info: Some("https://ca.example/ari".to_owned()),
        ..non_ari_dir.clone()
    };

    let without_ari = build_acme_new_order_payload(&domains, "", &non_ari_dir, Some("old-cert-id.123"));
    assert!(
        !without_ari.contains("\"replaces\""),
        "non-ARI directory must NEVER receive RFC 9773 replaces: {without_ari}"
    );

    let with_ari = build_acme_new_order_payload(&domains, "", &ari_dir, Some("old-cert-id.123"));
    assert!(
        with_ari.contains(r#""replaces":"old-cert-id.123""#),
        "ARI-capable directory must include replaces when renewing: {with_ari}"
    );

    let first_issue_ari = build_acme_new_order_payload(&domains, "", &ari_dir, None);
    assert!(
        !first_issue_ari.contains("\"replaces\""),
        "initial issuance without prior cert ID must not send replaces: {first_issue_ari}"
    );
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "end-to-end OCSP worker test covers static disk reload immediate wake and expired staple clearing on both static and dynamic workers"
)]
fn ocsp_workers_wake_on_static_reload_and_clear_expired_staples() {
    use super::workers::{run_dynamic_ocsp_worker, run_static_ocsp_worker};
    use aws_lc_rs::digest::{self, SHA1_FOR_LEGACY_USE_ONLY};
    use aws_lc_rs::signature::Ed25519KeyPair;
    use rustls::pki_types::CertificateDer;
    use rustls::sign::CertifiedKey;

    fn der_tlv(tag: u8, body: &[u8]) -> Vec<u8> {
        let mut out = vec![tag];
        let len = body.len();
        if len < 128 {
            out.push(u8::try_from(len).unwrap());
        } else if len <= 0xff {
            out.push(0x81);
            out.push(u8::try_from(len).unwrap());
        } else {
            out.push(0x82);
            out.push(u8::try_from((len >> 8) & 0xff).unwrap());
            out.push(u8::try_from(len & 0xff).unwrap());
        }
        out.extend_from_slice(body);
        out
    }

    fn der_seq(parts: &[Vec<u8>]) -> Vec<u8> {
        let mut body = Vec::new();
        for p in parts {
            body.extend_from_slice(p);
        }
        der_tlv(0x30, &body)
    }

    fn format_gen_time(unix_secs: u64) -> Vec<u8> {
        // Compute UTC YYYYMMDDHHMMSSZ via civil_from_days algorithm (Howard Hinnant).
        let days = i64::try_from(unix_secs / 86_400).unwrap();
        let rem = unix_secs % 86_400;
        let hh = rem / 3600;
        let mm = (rem % 3600) / 60;
        let ss = rem % 60;
        let shifted = days + 719_468;
        let era = shifted.div_euclid(146_097);
        let doe = shifted - era * 146_097;
        let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
        let mut year = yoe + era * 400;
        let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
        let mp = (5 * doy + 2) / 153;
        let day = doy - (153 * mp + 2) / 5 + 1;
        let month = if mp < 10 { mp + 3 } else { mp - 9 };
        if month <= 2 {
            year += 1;
        }
        let formatted = format!("{year:04}{month:02}{day:02}{hh:02}{mm:02}{ss:02}Z");
        der_tlv(0x18, formatted.as_bytes())
    }

    fn build_signed_ocsp(
        leaf_der: &[u8],
        issuer_der: &[u8],
        issuer_ed25519: &Ed25519KeyPair,
        produced_at: u64,
        this_update: u64,
        next_update: u64,
    ) -> Vec<u8> {
        let (_, leaf) = x509_parser::parse_x509_certificate(leaf_der).unwrap();
        let (_, issuer) = x509_parser::parse_x509_certificate(issuer_der).unwrap();
        let name_hash = digest::digest(
            &SHA1_FOR_LEGACY_USE_ONLY,
            issuer.tbs_certificate.subject.as_raw(),
        );
        let key_hash = digest::digest(
            &SHA1_FOR_LEGACY_USE_ONLY,
            issuer.tbs_certificate.subject_pki.subject_public_key.data.as_ref(),
        );
        let oid_sha1 = der_tlv(0x06, &[0x2b, 0x0e, 0x03, 0x02, 0x1a]);
        let cert_id = der_seq(&[
            der_seq(&[oid_sha1, der_tlv(0x05, &[])]),
            der_tlv(0x04, name_hash.as_ref()),
            der_tlv(0x04, key_hash.as_ref()),
            der_tlv(0x02, leaf.tbs_certificate.raw_serial()),
        ]);
        let single_resp = der_seq(&[
            cert_id,
            der_tlv(0x80, &[]), // good
            format_gen_time(this_update),
            der_tlv(0xA0, &format_gen_time(next_update)),
        ]);
        let resp_data = der_seq(&[
            der_tlv(0xA1, issuer.tbs_certificate.subject.as_raw()),
            format_gen_time(produced_at),
            der_seq(&[single_resp]),
        ]);
        let sig = issuer_ed25519.sign(&resp_data);
        let mut sig_bits = Vec::with_capacity(1 + sig.as_ref().len());
        sig_bits.push(0);
        sig_bits.extend_from_slice(sig.as_ref());
        let ed25519_alg = der_seq(&[der_tlv(0x06, &[0x2b, 0x65, 0x70])]);
        let basic = der_seq(&[resp_data, ed25519_alg, der_tlv(0x03, &sig_bits)]);
        let oid_basic = der_tlv(0x06, &[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x30, 0x01, 0x01]);
        let resp_bytes = der_seq(&[oid_basic, der_tlv(0x04, &basic)]);
        der_seq(&[der_tlv(0x0A, &[0]), der_tlv(0xA0, &resp_bytes)])
    }

    fn pem_block(label: &str, der: &[u8]) -> String {
        use base64ct::{Base64, Encoding as _};
        use std::fmt::Write as _;
        let encoded = Base64::encode_string(der);
        let mut out = format!("-----BEGIN {label}-----\n");
        for chunk in encoded.as_bytes().chunks(64) {
            out.push_str(std::str::from_utf8(chunk).unwrap());
            out.push('\n');
        }
        let _ = writeln!(out, "-----END {label}-----");
        out
    }

    fn issue_leaf_with_aia(
        issuer: &rcgen::CertifiedIssuer<'static, rcgen::KeyPair>,
        cn: &str,
        ocsp_url: &str,
    ) -> (String, String, Vec<u8>, Vec<u8>) {
        let mut params = rcgen::CertificateParams::new(vec![cn.to_owned()]).unwrap();
        // Authority Information Access extension (1.3.6.1.5.5.7.1.1) with id-ad-ocsp (1.3.6.1.5.5.7.48.1).
        let oid_ocsp = der_tlv(0x06, &[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x30, 0x01]);
        let access_desc = der_seq(&[oid_ocsp, der_tlv(0x86, ocsp_url.as_bytes())]);
        let aia_val = der_seq(&[access_desc]);
        params.custom_extensions.push(rcgen::CustomExtension::from_oid_content(
            &[1, 3, 6, 1, 5, 5, 7, 1, 1],
            aia_val,
        ));
        let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ED25519).unwrap();
        let cert = params.signed_by(&key, issuer).unwrap();
        let cert_der = cert.der().to_vec();
        let key_der = key.serialize_der();
        (
            pem_block("CERTIFICATE", &cert_der),
            pem_block("PRIVATE KEY", &key_der),
            cert_der,
            key_der,
        )
    }

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    rt.block_on(async {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let ocsp_url = format!("http://{addr}/ocsp");

        let mut ca_params = rcgen::CertificateParams::new(Vec::new()).unwrap();
        ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        let ca_key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ED25519).unwrap();
        let ca_ed25519 = Ed25519KeyPair::from_pkcs8(ca_key.serialize_der().as_ref()).unwrap();
        let ca_issuer = rcgen::CertifiedIssuer::self_signed(ca_params, ca_key).unwrap();
        let ca_der = ca_issuer.der().to_vec();
        let ca_pem = pem_block("CERTIFICATE", &ca_der);

        let (leaf1_pem, leaf1_key_pem, leaf1_der, _) =
            issue_leaf_with_aia(&ca_issuer, "static1.ocsp.test", &ocsp_url);
        let (leaf2_pem, leaf2_key_pem, leaf2_der, leaf2_key_der) =
            issue_leaf_with_aia(&ca_issuer, "static2.ocsp.test", &ocsp_url);

        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let ocsp1 = build_signed_ocsp(&leaf1_der, &ca_der, &ca_ed25519, now - 10, now - 10, now + 300);
        // Short nextUpdate (+2s) on leaf2 so refresh failure quickly expires past nextUpdate!
        let ocsp2 = build_signed_ocsp(&leaf2_der, &ca_der, &ca_ed25519, now - 10, now - 10, now + 2);

        let current_ocsp: Arc<std::sync::Mutex<Option<Vec<u8>>>> =
            Arc::new(std::sync::Mutex::new(Some(ocsp1.clone())));
        let ocsp_srv = Arc::clone(&current_ocsp);
        let server_task = tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                let mut buf = vec![0u8; 4096];
                let _ = sock.read(&mut buf).await;
                let payload = ocsp_srv.lock().unwrap().clone();
                if let Some(der) = payload {
                    let hdr = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/ocsp-response\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        der.len()
                    );
                    let _ = sock.write_all(hdr.as_bytes()).await;
                    let _ = sock.write_all(&der).await;
                } else {
                    let _ = sock
                        .write_all(b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                        .await;
                }
            }
        });

        let dir = temp_test_dir("b02-ocsp");
        let cert_path = dir.join("server.crt");
        let key_path = dir.join("server.key");
        std::fs::write(&cert_path, format!("{leaf1_pem}\n{ca_pem}")).unwrap();
        std::fs::write(&key_path, &leaf1_key_pem).unwrap();

        let cfg_json = format!(
            r#"{{
                "general": {{"schema": {{"major": 1, "minor": 0}}}},
                "certificates": [{{
                    "tag": "static-ocsp",
                    "type": "static",
                    "settings": {{
                        "certFile": "{}",
                        "keyFile": "{}",
                        "autoReload": true,
                        "ocspStapling": true
                    }}
                }}],
                "inbound": [{{
                    "tag": "in-s",
                    "protocol": "socks",
                    "listen": {{"address": "127.0.0.1", "port": 10940}},
                    "settings": {{"versions": ["5"], "udpRelay": false}},
                    "security": {{"type": "tls", "settings": {{"certificates": [{{"provider": "static-ocsp"}}]}}}}
                }}],
                "outbound": [{{"tag": "d", "protocol": "direct"}}],
                "route": {{"final": "d"}}
            }}"#,
            cert_path.to_string_lossy().replace('\\', "\\\\"),
            key_path.to_string_lossy().replace('\\', "\\\\"),
        );
        let core_plan = weneed_config_adapter::parse_native_config_json(&cfg_json).unwrap();
        let weneed_config_adapter::NativeCertificateProviderKind::Static { material, .. } =
            &core_plan.certificate_providers()[0].kind
        else {
            panic!("expected static certificate provider");
        };
        let live_reload = test_live_reload();
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let resolver = live_reload
            .server_cert_resolver(material, &provider)
            .unwrap();

        let platform = weneed_platform_net::PlatformNetwork::new(
            Arc::new(weneed_platform_net::AllowAllSocketPolicy),
            weneed_platform_net::PlatformNetworkCoverage::all(),
        );
        let http = CertHttpClient {
            platform,
            live_reload: Some(Arc::clone(&live_reload)),
            transport: None,
            detour_index: None,
            domain_resolver: None,
            user_agent: "weneed-test".into(),
            trust: CertHttpTrust::Default,
        };
        let stop = CancellationToken::new();

        // 1. Static OCSP worker fetches initial staple for leaf1.
        let static_handle = tokio::spawn(run_static_ocsp_worker(
            Arc::clone(&resolver),
            http.clone(),
            Arc::clone(&live_reload),
            None,
            stop.clone(),
        ));
        for _ in 0..40 {
            if resolver.current_certified_key().ocsp.as_deref() == Some(ocsp1.as_slice()) {
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        assert_eq!(
            resolver.current_certified_key().ocsp.as_deref(),
            Some(ocsp1.as_slice()),
            "static OCSP worker should fetch initial staple"
        );

        // 2. Static cert reloads on disk -> worker wakes IMMEDIATELY (without waiting 150s!)
        //    and fetches ocsp2 for leaf2.
        *current_ocsp.lock().unwrap() = Some(ocsp2.clone());
        std::fs::write(&cert_path, format!("{leaf2_pem}\n{ca_pem}")).unwrap();
        std::fs::write(&key_path, &leaf2_key_pem).unwrap();
        assert!(live_reload.poll_once() >= 1);
        for _ in 0..60 {
            if resolver.current_certified_key().ocsp.as_deref() == Some(ocsp2.as_slice()) {
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        assert_eq!(
            resolver.current_certified_key().ocsp.as_deref(),
            Some(ocsp2.as_slice()),
            "static OCSP worker must wake immediately upon disk cert reload"
        );

        // 3. Responder fails & nextUpdate (+2s) expires -> static worker MUST clear expired staple.
        *current_ocsp.lock().unwrap() = None;
        for _ in 0..160 {
            if resolver.current_certified_key().ocsp.is_none() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        assert!(
            resolver.current_certified_key().ocsp.is_none(),
            "static OCSP worker must clear expired staple when refresh fails past nextUpdate"
        );

        // 4. Dynamic OCSP worker also clears expired staple past nextUpdate.
        let now2 = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let ocsp_dyn = build_signed_ocsp(&leaf2_der, &ca_der, &ca_ed25519, now2 - 10, now2 - 10, now2 + 2);
        *current_ocsp.lock().unwrap() = Some(ocsp_dyn.clone());
        let dyn_slot = Arc::new(DynamicCertSlot::new("dyn-ocsp".into(), true));
        let signing = provider
            .key_provider
            .load_private_key(rustls::pki_types::PrivateKeyDer::Pkcs8(
                rustls::pki_types::PrivatePkcs8KeyDer::from(leaf2_key_der),
            ))
            .unwrap();
        let dyn_ck = CertifiedKey::new(
            vec![CertificateDer::from(leaf2_der), CertificateDer::from(ca_der)],
            signing,
        );
        dyn_slot.set_certified_key(
            dyn_ck,
            weneed_config_adapter::PersistedCertMetadataWire {
                provider_kind: "acme".to_owned(),
                issued_at_unix: now2 - 10,
                expires_at_unix: now2 + 3600,
                domains_fingerprint: "fp".to_owned(),
                ari_cert_id: None,
                ari_next_check_unix: None,
                ari_window_start_unix: None,
                ari_window_end_unix: None,
                ari_selected_renew_unix: None,
                ari_last_replaced_cert_id: None,
            },
            &live_reload,
        );
        let dyn_handle = tokio::spawn(run_dynamic_ocsp_worker(
            Arc::clone(&dyn_slot),
            http,
            Arc::clone(&live_reload),
            None,
            stop.clone(),
        ));
        for _ in 0..40 {
            if dyn_slot.current().and_then(|c| c.ocsp.clone()).as_deref() == Some(ocsp_dyn.as_slice())
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        assert_eq!(
            dyn_slot.current().and_then(|c| c.ocsp.clone()).as_deref(),
            Some(ocsp_dyn.as_slice())
        );

        *current_ocsp.lock().unwrap() = None;
        for _ in 0..160 {
            if dyn_slot.current().and_then(|c| c.ocsp.clone()).is_none() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        assert!(
            dyn_slot.current().and_then(|c| c.ocsp.clone()).is_none(),
            "dynamic OCSP worker must clear expired staple when refresh fails past nextUpdate"
        );

        stop.cancel();
        let _ = static_handle.await;
        let _ = dyn_handle.await;
        server_task.abort();
        let _ = std::fs::remove_dir_all(&dir);
    });
}
