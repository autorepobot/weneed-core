// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::*;
use crate::cert_crypto::{
    DerReader, der_integer_unsigned, der_seq_vecs, der_tlv, pem_encode, sign_local_ca_leaf_at,
    validate_and_load_local_ca_at,
};
use aws_lc_rs::rand::{SecureRandom, SystemRandom};
use rustls::pki_types::CertificateDer;
use std::collections::HashMap;
use std::io;
use std::net::{Ipv4Addr, SocketAddr};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use weneed_config_adapter::AcmeDirectoryWire;
use weneed_config_adapter::{RemoteOrigin, TlsMaterial};

use super::super::challenges::{Http01ChallengeRegistry, TlsAlpn01Coordinator};
use super::super::store::DynamicCertSlot;
use crate::cert_http::{CertHttpClient, CertHttpTrust};

fn build_test_ca(cn: &str, ca_key: &ManagedSigningKey) -> (CertificateDer<'static>, String) {
    let key_hash = {
        let spki = ca_key.spki_der();
        let mut r = DerReader::new(&spki);
        let body = r.expect_tag(0x30).expect("spki sequence");
        let mut inner = DerReader::new(body);
        let _ = inner.read_tlv().expect("alg seq");
        let bs = inner.expect_tag(0x03).expect("bit string");
        digest::digest(&aws_lc_rs::digest::SHA1_FOR_LEGACY_USE_ONLY, &bs[1..])
            .as_ref()
            .to_vec()
    };
    let mut serial = [0_u8; 8];
    serial[0] = 0x21;
    serial[7] = 0x07;
    let validity = der_seq_vecs(&[
        der_tlv(0x18, b"20200101000000Z"),
        der_tlv(0x18, b"20350101000000Z"),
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
    let sig = ca_key.sign_x509(&tbs).expect("sign test CA");
    let mut bs_body = Vec::with_capacity(1 + sig.len());
    bs_body.push(0);
    bs_body.extend_from_slice(&sig);
    let cert_der = der_seq_vecs(&[tbs, sig_alg, der_tlv(0x03, &bs_body)]);
    let cert_pem = pem_encode("CERTIFICATE", &cert_der);
    (CertificateDer::from(cert_der), cert_pem)
}

tokio::task_local! {
    // Scoped only to the supervisor under test. Unrelated workers share no state.
    static OBSERVER: tokio::sync::mpsc::Sender<(u64, Option<AcmeDirectoryWire>)>;
}

pub(super) fn observe_backoff(now: u64, directory: Option<&AcmeDirectoryWire>) {
    if let Ok(sent) = OBSERVER.try_with(|tx| tx.try_send((now, directory.cloned()))) {
        sent.expect("one observed ARI backoff per fixture");
    }
}

#[derive(Clone, Copy)]
enum DirectoryReply {
    NoRenewalInfo,
    Unavailable,
}

async fn read_directory_request(stream: &mut tokio::net::TcpStream) -> io::Result<()> {
    let mut head = Vec::new();
    let mut buf = [0u8; 11];
    while head.len() < 8192 {
        let n = stream.read(&mut buf).await?;
        if n == 0 {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
        head.extend_from_slice(&buf[..n]);
        if head.ends_with(b"\r\n\r\n") {
            if head.len() <= 8192 && head.starts_with(b"GET /dir HTTP/1.1\r\n") {
                return Ok(());
            }
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "unexpected ACME request",
            ));
        }
    }
    Err(io::Error::new(
        io::ErrorKind::InvalidData,
        "oversized ACME request",
    ))
}

async fn directory_server(
    listener: TcpListener,
    base: String,
    reply: DirectoryReply,
    blocked: Option<std::path::PathBuf>,
    stop: CancellationToken,
) -> io::Result<usize> {
    let mut count = 0;
    loop {
        let (mut stream, _) = tokio::select! {
            biased;
            () = stop.cancelled() => return Ok(count),
            incoming = listener.accept() => incoming?,
        };
        read_directory_request(&mut stream).await?;
        if let Some(path) = &blocked {
            // Block the exact destination only after a verified generation
            // has initiated the ARI request.
            std::fs::create_dir(path)?;
        }
        let (status, body) = match reply {
            DirectoryReply::NoRenewalInfo => (
                "200 OK",
                format!(
                    "{{\"newNonce\":\"{base}/nonce\",\"newAccount\":\"{base}/acc\",\"newOrder\":\"{base}/order\"}}"
                ),
            ),
            DirectoryReply::Unavailable => ("503 Service Unavailable", "{}".to_owned()),
        };
        let head = format!(
            "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            body.len()
        );
        stream.write_all(head.as_bytes()).await?;
        stream.write_all(body.as_bytes()).await?;
        stream.shutdown().await?;
        count += 1;
    }
}

#[test]
fn missing_renewal_info_does_not_leave_overdue_next_check() {
    run_backoff_case(DirectoryReply::NoRenewalInfo, false);
}

#[test]
fn unavailable_directory_backs_off_without_caching_a_directory() {
    run_backoff_case(DirectoryReply::Unavailable, false);
}

#[test]
fn renewal_record_failure_warns_and_keeps_the_memory_schedule() {
    run_backoff_case(DirectoryReply::NoRenewalInfo, true);
}

fn run_backoff_case(reply: DirectoryReply, block_metadata: bool) {
    let mut id = [0; 16];
    SystemRandom::new().fill(&mut id).expect("fixture id");
    let data_root =
        std::env::temp_dir().join(format!("ari-backoff-{:032x}", u128::from_be_bytes(id)));
    std::fs::create_dir(&data_root).expect("create isolated ARI directory");
    let data_dir = data_root.join("acme");
    std::fs::create_dir(&data_dir).expect("create ACME directory");
    let warnings = data_root.join("warnings.log");
    let log = block_metadata.then(|| {
        super::super::fixtures::warning_log(&warnings)
    });

    let ca_key = ManagedSigningKey::generate(CertKeyType::P256).expect("generate CA key");
    let (_, ca_pem) = build_test_ca("ARI No RI CA", &ca_key);
    let now = now_unix_secs();
    let ca = validate_and_load_local_ca_at(&ca_pem, ca_key.pem_str(), now).expect("load test CA");
    let (cert_der, key1) = sign_local_ca_leaf_at(
        &ca,
        "ari-nori.example.test",
        86_400,
        CertKeyType::P256,
        &[SanEntry::Dns("ari-nori.example.test".to_owned())],
        now,
    )
    .expect("sign test leaf");

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("build test runtime");
    rt.block_on(async move {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .expect("bind loopback port 0");
        let port = listener.local_addr().expect("local addr").port();
        let base = format!("http://127.0.0.1:{port}");
        let acme_plan = NativeAcmePlan {
            domains: vec![AcmeIdentifierPlan::DnsExact(
                "ari-nori.example.test".to_owned(),
            )]
            .into_boxed_slice(),
            default_server_name: "ari-nori.example.test".into(),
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
                    .expect("gen account key")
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
        let (issued_at_unix, expires_at_unix) =
            cert_validity_unix(&cert_der).expect("issued leaf dates");
        let meta = PersistedCertMetadataWire {
            provider_kind: "acme".to_owned(),
            issued_at_unix,
            expires_at_unix,
            domains_fingerprint: fp.clone(),
            ari_cert_id: Some(compute_ari_cert_id(&cert_der).expect("issued renewal id")),
            ari_next_check_unix: Some(1),
            ari_window_start_unix: None,
            ari_window_end_unix: None,
            ari_selected_renew_unix: Some(now + 20_000),
            ari_last_replaced_cert_id: None,
        };
        let store = super::super::generation::Store::acme(&acme_plan, &fp);
        store.publish_peer(&pem_encode("CERTIFICATE", &cert_der), key1.pem_str(), &meta)
            .expect("initial generation");
        let schedule = store.schedule_path_for_test().expect("selected schedule");
        let slot = Arc::new(DynamicCertSlot::new("ari-nori-slot".into(), false));
        slot.set_certified_key(
            CertifiedKey::new(
                vec![cert_der],
                key1.to_rustls_signing_key().expect("rustls key"),
            ),
            meta,
            &super::super::fixtures::registry(),
        );

        let srv_stop = CancellationToken::new();
        let srv = tokio::spawn(directory_server(
            listener,
            base.clone(),
            reply,
            block_metadata.then(|| schedule.clone()),
            srv_stop.clone(),
        ));

        let live = super::super::fixtures::registry();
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
        let acct_key = ManagedSigningKey::generate(CertKeyType::P256).expect("account signing key");
        let w_stop = CancellationToken::new();
        let (tx, mut observed) = tokio::sync::mpsc::channel(1);
        let worker = tokio::spawn(OBSERVER.scope(
            tx,
            run_acme_provider_worker(
                PreparedAcmeMeta {
                    tag: "ari-nori-slot".into(),
                    plan: acme_plan,
                    slot: Arc::clone(&slot),
                    trust: CertHttpTrust::Default,
                    initial_account_key: Some(acct_key),
                },
                client.clone(),
                client.clone(),
                Arc::clone(&reg),
                Arc::clone(&live),
                log,
                w_stop.clone(),
            ),
        ));
        let result = tokio::time::timeout(Duration::from_secs(20), observed.recv()).await;
        w_stop.cancel();
        let joined = tokio::time::timeout(Duration::from_secs(10), worker).await;
        srv_stop.cancel();
        let count = tokio::time::timeout(Duration::from_secs(10), srv)
            .await
            .expect("directory server stopped")
            .expect("directory server joined")
            .expect("directory request and response completed");
        joined.expect("worker stopped").expect("worker joined");
        assert_eq!(
            count, 1,
            "exactly one GET /dir and no ARI or order requests"
        );
        let (poll_time, cached) = result
            .expect("bounded ARI poll")
            .expect("published backoff");
        match reply {
            DirectoryReply::NoRenewalInfo => {
                let directory = cached.expect("worker must successfully parse the directory");
                assert_eq!(directory.new_nonce, format!("{base}/nonce"));
                assert_eq!(directory.new_account, format!("{base}/acc"));
                assert_eq!(directory.new_order, format!("{base}/order"));
                assert_eq!(directory.renewal_info, None);
            }
            DirectoryReply::Unavailable => assert!(
                cached.is_none(),
                "HTTP 503 must not populate the directory cache"
            ),
        }
        let meta = slot
            .meta
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let meta = meta.as_ref().expect("published metadata");
        assert_eq!(meta.ari_next_check_unix, Some(poll_time + 60));
        assert_eq!(meta.ari_selected_renew_unix, Some(now + 20_000));
        if block_metadata {
            assert!(schedule.is_dir(), "the server blocked this generation after lookup");
            let diagnostic = std::fs::read_to_string(warnings).expect("renewal warning");
            assert!(
                diagnostic.trim() == "WARN [certificates] ACME renewal metadata could not be saved; keeping the in-memory schedule",
                "expected only a fixed, non-sensitive renewal warning"
            );
        } else {
            assert!(schedule.is_file(), "the ARI update was not made durable");
        }
    });
    std::fs::remove_dir_all(&data_root).expect("remove isolated ACME fixture");
}

#[test]
fn ari_backoff_helper_invariants_hold() {
    let base = PersistedCertMetadataWire {
        provider_kind: "acme".to_owned(),
        issued_at_unix: 100,
        expires_at_unix: 1000,
        domains_fingerprint: "fp".to_owned(),
        ari_cert_id: Some("c1".to_owned()),
        ari_next_check_unix: None,
        ari_window_start_unix: None,
        ari_window_end_unix: None,
        ari_selected_renew_unix: None,
        ari_last_replaced_cert_id: None,
    };
    assert_eq!(unreplaced_ari_cert_id(&base).as_deref(), Some("c1"));
    let mut replaced = base.clone();
    replaced.ari_last_replaced_cert_id = Some("c1".to_owned());
    assert_eq!(unreplaced_ari_cert_id(&replaced), None);
    assert_eq!(pick_uniform_window(50, 50), 50);
    assert_eq!(pick_uniform_window(200, 100), 200);
    for _ in 0..50 {
        let v = pick_uniform_window(1000, 1100);
        assert!((1000..1100).contains(&v));
    }
}
