// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::net::SocketAddr;
use std::path::Path;
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use bytes::Bytes;
use http::StatusCode;
use http::header::{CONTENT_LENGTH, CONTENT_TYPE};
use rustls::RootCertStore;
use rustls::pki_types::ServerName;
use tokio::sync::watch;
use weneed_reality_server_flight::CancellationToken;

use crate::h2_peer_settings::{FirstServerSettingsIo, H2_SETTINGS_FRAME_TYPE};
use crate::{PlatformNetwork, PlatformNetworkError};

use super::endpoint::{
    DohFailure, DohQueryError, DohQueryResult, DohTrustIdentity, DohUriError, PreparedDohEndpoint,
    prepare_doh_endpoint,
};
use super::exchange::{
    await_with_path, close_connection, has_dns_content_type, lock_recover, map_platform_failure,
    parse_content_length, run_connection_driver, with_path_admission,
};
use super::pool::{
    AbortOnDropDriver, AcquireAction, DohConnection, DohConnectionPool, DohDriverTerminal,
    DohPoolSlot,
};

fn path_context() -> (PlatformNetwork, crate::PathLease) {
    let authority = crate::NetworkAuthority::from_snapshot(crate::NetworkSourceSnapshot {
        source_epoch: 1,
        accepted_sequence: 1,
        default_ipv4: Some(crate::PathId(7)),
        paths: vec![crate::NetworkPath::new(
            crate::PathId(7),
            Some("192.0.2.7".parse().unwrap()),
        )],
        resolver_view: 1,
    })
    .unwrap();
    let lease = authority
        .commit_candidate(authority.begin_candidate().unwrap())
        .unwrap();
    (
        PlatformNetwork::default().with_network_authority(authority),
        lease,
    )
}

fn invalidate_path(platform: &PlatformNetwork) {
    platform
        .network_authority()
        .apply_snapshot(crate::NetworkSourceSnapshot {
            source_epoch: 1,
            accepted_sequence: 2,
            default_ipv4: None,
            paths: Vec::new(),
            resolver_view: 1,
        })
        .unwrap();
}

fn change_resolver_view(platform: &PlatformNetwork, lease: &crate::PathLease) {
    platform
        .network_authority()
        .apply_snapshot(crate::NetworkSourceSnapshot {
            source_epoch: 1,
            accepted_sequence: 2,
            default_ipv4: Some(lease.path().id),
            paths: vec![lease.path().clone()],
            resolver_view: 2,
        })
        .unwrap();
}

#[tokio::test(flavor = "current_thread")]
async fn doh_explicit_budget_errors_survive_ready_or_later_scope_change() {
    let (platform, lease) = path_context();
    let scope = platform.network_authority().resolver_scope();
    change_resolver_view(&platform, &lease);
    for (cancelled, elapsed, expected) in [
        (true, false, DohFailure::Cancelled),
        (false, true, DohFailure::DeadlineExceeded),
        (false, false, DohFailure::NetworkScope),
    ] {
        let (_sender, cancellation) = watch::channel(cancelled);
        let deadline = if elapsed {
            Instant::now()
                .checked_sub(std::time::Duration::from_secs(1))
                .unwrap()
        } else {
            Instant::now() + std::time::Duration::from_secs(2)
        };
        assert_eq!(
            await_with_path(
                std::future::pending::<()>(),
                deadline,
                cancellation,
                &platform,
                Some(&lease),
                Some(scope)
            )
            .await,
            Err(expected)
        );
    }
    for cancel_after_poll in [true, false] {
        let (platform, lease) = path_context();
        let scope = platform.network_authority().resolver_scope();
        let (sender, cancellation) = watch::channel(false);
        let work = async {
            change_resolver_view(&platform, &lease);
            if cancel_after_poll {
                sender.send_replace(true);
            }
            std::future::pending::<()>().await;
        };
        let expected = if cancel_after_poll {
            DohFailure::Cancelled
        } else {
            DohFailure::DeadlineExceeded
        };
        assert_eq!(
            await_with_path(
                work,
                Instant::now() + std::time::Duration::from_secs(1),
                cancellation,
                &platform,
                Some(&lease),
                Some(scope)
            )
            .await,
            Err(expected)
        );
        assert_ne!(platform.network_authority().resolver_scope(), scope);
    }
}

#[test]
fn current_fixed_binding_failures_are_network_errors_and_late_path_loss_preserves_first_error()
{
    for reason in [
        crate::PlatformPolicyError::InterfaceUnavailable,
        crate::PlatformPolicyError::SourceAddressUnavailable,
    ] {
        assert_eq!(
            map_platform_failure(PlatformNetworkError::PolicyDenied { reason }),
            DohFailure::Tcp
        );
    }
    for admission in [
        crate::NetworkAdmissionError::NoDefaultPath,
        crate::NetworkAdmissionError::FixedInterfaceUnavailable,
        crate::NetworkAdmissionError::FixedSourceAddressUnavailable,
    ] {
        assert_eq!(
            map_platform_failure(PlatformNetworkError::NetworkAdmission(admission)),
            DohFailure::Tcp
        );
    }
    for admission in [
        crate::NetworkAdmissionError::StaleResolverScope,
        crate::NetworkAdmissionError::StaleCandidate,
    ] {
        assert_eq!(
            map_platform_failure(PlatformNetworkError::NetworkAdmission(admission)),
            DohFailure::NetworkScope
        );
    }
    assert_eq!(
        map_platform_failure(PlatformNetworkError::NetworkAdmission(
            crate::NetworkAdmissionError::Stopped
        )),
        DohFailure::Cancelled
    );
    assert_eq!(
        map_platform_failure(PlatformNetworkError::PolicyDenied {
            reason: crate::PlatformPolicyError::Unavailable
        }),
        DohFailure::Tcp
    );
    let (platform, lease) = path_context();
    let (_sender, terminal) = watch::channel(None);
    let connection = DohConnection {
        generation: 1,
        sender: Mutex::new(None),
        terminal,
        driver: Mutex::new(None),
        path_lease: Some(lease),
        tls_guard: None,
    };
    invalidate_path(&platform);
    assert_eq!(
        connection.refine_fatal_failure(DohFailure::Cancelled),
        DohFailure::Cancelled
    );
    assert_eq!(
        connection.refine_fatal_failure(DohFailure::DeadlineExceeded),
        DohFailure::DeadlineExceeded
    );
    assert_eq!(
        connection.refine_fatal_failure(DohFailure::H2),
        DohFailure::NetworkScope
    );
    assert_eq!(
        connection.refine_fatal_failure(DohFailure::Tls),
        DohFailure::NetworkScope
    );
}

#[tokio::test(flavor = "current_thread")]
async fn stale_resolver_scope_cannot_create_doh_parent_or_poll_last_io() {
    let (platform, lease) = path_context();
    let scope = platform.network_authority().resolver_scope();
    platform
        .network_authority()
        .apply_snapshot(crate::NetworkSourceSnapshot {
            source_epoch: 1,
            accepted_sequence: 2,
            default_ipv4: Some(lease.path().id),
            paths: vec![lease.path().clone()],
            resolver_view: 2,
        })
        .unwrap();
    assert!(!lease.is_cancelled());
    let pool = DohConnectionPool::<u64>::test_roots_with_network(
        RootCertStore::empty(),
        1,
        platform.clone(),
        CancellationToken::new(),
    )
    .unwrap();
    let endpoint = prepare_doh_endpoint("https://127.0.0.1:9/dns-query", 0).unwrap();
    let (_sender, cancellation) = watch::channel(false);
    let failure = Box::pin(pool.query_scoped(
        1,
        &endpoint,
        endpoint.literal_socket().unwrap(),
        &[0; 12],
        Instant::now() + std::time::Duration::from_secs(2),
        cancellation,
        Some(scope),
    ))
    .await
    .unwrap_err();
    assert_eq!(failure.failure, DohFailure::NetworkScope);
    assert_eq!(failure.new_connections, 0);
    assert_eq!(pool.test_slot_count(), 0);
    assert_eq!(platform.report().sockets_created(), 0);
    let admitted = std::sync::atomic::AtomicBool::new(false);
    assert_eq!(
        with_path_admission(&platform, None, Some(scope), || admitted
            .store(true, Ordering::Release)),
        Err(DohFailure::NetworkScope)
    );
    assert!(!admitted.load(Ordering::Acquire));
}

#[tokio::test(flavor = "current_thread")]
async fn fixed_path_stage_rejects_pending_and_late_handshake_results() {
    let (platform, lease) = path_context();
    let (_sender, cancellation) = watch::channel(false);
    let polled = tokio::sync::Notify::new();
    let work = await_with_path(
        async {
            polled.notify_one();
            std::future::pending::<()>().await;
        },
        Instant::now() + std::time::Duration::from_secs(2),
        cancellation.clone(),
        &platform,
        Some(&lease),
        None,
    );
    let change = async {
        polled.notified().await;
        invalidate_path(&platform);
    };
    let (result, ()) = tokio::join!(work, change);
    assert_eq!(result, Err(DohFailure::NetworkScope));

    let (platform, lease) = path_context();
    let result = await_with_path(
        async {
            invalidate_path(&platform);
            b"late authenticated result"
        },
        Instant::now() + std::time::Duration::from_secs(2),
        cancellation,
        &platform,
        Some(&lease),
        None,
    )
    .await;
    assert_eq!(result, Err(DohFailure::NetworkScope));
    let committed = std::sync::atomic::AtomicBool::new(false);
    assert_eq!(
        with_path_admission(&platform, Some(&lease), None, || committed
            .store(true, Ordering::Release)),
        Err(DohFailure::NetworkScope)
    );
    assert!(!committed.load(Ordering::Acquire));
}

#[tokio::test(flavor = "current_thread")]
async fn revoked_doh_slot_is_unhealthy_before_token_notification() {
    let (platform, lease) = path_context();
    let (_tx, terminal) = watch::channel(None);
    let connection = DohConnection {
        generation: 1,
        sender: Mutex::new(None),
        terminal,
        driver: Mutex::new(None),
        path_lease: Some(lease.clone()),
        tls_guard: None,
    };
    assert!(connection.is_healthy());
    let (entered, release) = lease.arm_cancellation_probe_for_test();
    let stop = platform.network_authority().clone();
    let worker = std::thread::spawn(move || stop.stop());
    entered.recv_timeout(Duration::from_secs(15)).expect("begin revocation");
    assert!(!lease.is_cancelled());
    let healthy = connection.is_healthy();
    let terminal = connection.terminal_failure();
    let failure = connection.refine_fatal_failure(DohFailure::H2PeerEof);
    release.send(()).expect("let stop complete");
    worker.join().expect("authority stopped");
    assert!(!healthy, "revoked DoH slot remains reusable");
    assert_eq!(terminal, DohFailure::NetworkScope);
    assert_eq!(failure, DohFailure::NetworkScope);
}

#[tokio::test(flavor = "current_thread")]
async fn fixed_path_parent_driver_cancels_and_old_retirement_preserves_replacement() {
    let (platform, lease) = path_context();
    let pool = DohConnectionPool::<u64>::test_roots_with_network(
        RootCertStore::empty(),
        1,
        platform.clone(),
        CancellationToken::new(),
    )
    .unwrap();
    let (terminal_sender, mut terminal) = watch::channel(None);
    let handle = tokio::spawn(run_connection_driver(
        std::future::pending::<Result<(), h2::Error>>(),
        Some(lease.clone()),
        terminal_sender,
    ));
    let old = Arc::new(DohConnection {
        generation: 7,
        sender: Mutex::new(None),
        terminal: terminal.clone(),
        driver: Mutex::new(Some(AbortOnDropDriver::new(handle))),
        path_lease: Some(lease),
        tls_guard: None,
    });
    assert!(old.is_healthy());
    lock_recover(&pool.inner.state)
        .slots
        .insert(3, DohPoolSlot::Ready(Arc::clone(&old)));
    invalidate_path(&platform);
    tokio::time::timeout(std::time::Duration::from_secs(2), terminal.changed())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(*terminal.borrow(), Some(DohDriverTerminal::NetworkScope));
    assert!(!old.is_healthy());
    assert_eq!(old.terminal_failure(), DohFailure::NetworkScope);
    let action = pool.select_acquire_action(&3, &mut None).unwrap();
    let AcquireAction::Retire(retired) = action else {
        panic!("cancelled parent reused")
    };
    close_connection(retired).await;
    assert!(lock_recover(&old.driver).is_none());

    let (_platform, fresh) = path_context();
    let (_sender, terminal) = watch::channel(None);
    let replacement = Arc::new(DohConnection {
        generation: 8,
        sender: Mutex::new(None),
        terminal,
        driver: Mutex::new(None),
        path_lease: Some(fresh),
        tls_guard: None,
    });
    lock_recover(&pool.inner.state)
        .slots
        .insert(3, DohPoolSlot::Ready(Arc::clone(&replacement)));
    pool.retire(&3, old.generation).await;
    assert_eq!(pool.test_slot_count(), 1);
    assert!(replacement.is_healthy());
    pool.shutdown().await;
    assert_eq!(pool.test_slot_count(), 0);
}

#[test]
fn compiler_normalizes_only_the_bounded_literal_profile() {
    let ipv4 = prepare_doh_endpoint("HTTPS://192.0.2.1", 0).unwrap();
    assert_eq!(
        ipv4.literal_socket(),
        Some("192.0.2.1:443".parse().unwrap())
    );
    assert_eq!(ipv4.canonical_url(), "https://192.0.2.1/");
    assert_eq!(ipv4.authority(), "192.0.2.1");
    assert_eq!(ipv4.path_and_query(), "/");

    let explicit = prepare_doh_endpoint("https://192.0.2.1:8443/dns%2Dquery?x=%2F", 0).unwrap();
    assert_eq!(
        explicit.literal_socket(),
        Some("192.0.2.1:8443".parse().unwrap())
    );
    assert_eq!(explicit.authority(), "192.0.2.1:8443");
    assert_eq!(explicit.path_and_query(), "/dns%2Dquery?x=%2F");

    let ipv6 = prepare_doh_endpoint("https://[2001:db8::1]:443/query", 0).unwrap();
    assert_eq!(
        ipv6.literal_socket(),
        Some("[2001:db8::1]:443".parse().unwrap())
    );
    assert_eq!(ipv6.authority(), "[2001:db8::1]:443");

    let query_only = prepare_doh_endpoint("https://192.0.2.1?dns=1", 0).unwrap();
    assert_eq!(query_only.canonical_url(), "https://192.0.2.1/?dns=1");
    assert_eq!(query_only.path_and_query(), "/?dns=1");
}

#[test]
fn compiler_prepares_the_bounded_domain_profile() {
    let endpoint =
        prepare_doh_endpoint("HTTPS://Resolver.Example.:443/dns%2Dquery?x=%2F", 0).unwrap();
    assert_eq!(
        endpoint.canonical_url(),
        "https://resolver.example:443/dns%2Dquery?x=%2F"
    );
    assert_eq!(endpoint.literal_socket(), None);
    assert_eq!(endpoint.domain(), Some("resolver.example"));
    assert_eq!(endpoint.port(), 443);
    assert_eq!(endpoint.authority(), "resolver.example:443");
    assert_eq!(endpoint.path_and_query(), "/dns%2Dquery?x=%2F");
    assert!(matches!(
        endpoint.tls_server_name(),
        ServerName::DnsName(name) if name.as_ref() == "resolver.example"
    ));

    let query_only = prepare_doh_endpoint("https://XN--BCHER-KVA.example?dns=1", 0).unwrap();
    assert_eq!(
        query_only.canonical_url(),
        "https://xn--bcher-kva.example/?dns=1"
    );

    let leading_zero_port = prepare_doh_endpoint("https://Resolver.Example:00443?", 0).unwrap();
    assert_eq!(
        leading_zero_port.canonical_url(),
        "https://resolver.example:443/?"
    );
    assert_eq!(leading_zero_port.authority(), "resolver.example:443");
    assert_eq!(leading_zero_port.path_and_query(), "/?");
}

#[test]
fn compiler_accepts_exact_dns_name_boundaries_and_rejects_overflow() {
    let label_63 = "a".repeat(63);
    let max_name = format!("{label_63}.{label_63}.{label_63}.{}", "b".repeat(61));
    assert_eq!(max_name.len(), 253);
    let endpoint = prepare_doh_endpoint(&format!("https://{max_name}/dns-query"), 0).unwrap();
    assert_eq!(endpoint.domain(), Some(max_name.as_str()));

    let label_overflow = format!("https://{}.example/dns-query", "a".repeat(64));
    assert_eq!(
        prepare_doh_endpoint(&label_overflow, 0).unwrap_err(),
        DohUriError::InvalidDomain
    );
    let name_overflow = format!("{label_63}.{label_63}.{label_63}.{}", "b".repeat(62));
    assert_eq!(name_overflow.len(), 254);
    assert_eq!(
        prepare_doh_endpoint(&format!("https://{name_overflow}/dns-query"), 0).unwrap_err(),
        DohUriError::InvalidDomain
    );
}

#[test]
fn compiler_rejects_every_ambiguous_or_invalid_form() {
    for value in [
        "https://user@192.0.2.1/",
        "https://192.0.2.1:0/",
        "https://192.0.2.1:",
        "https://192.0.2.1:abc/",
        "https://192.0.2.1:65536/",
        "https://192.0.2.1/#fragment",
        "https://[2001:db8::1",
        "https://[2001:db8::1]:",
        "https://[2001:db8::1]:abc/",
        "https://[2001:db8::1]:65536/",
        "https://[2001:db8::1]junk/",
        "https:192.0.2.1",
        "https:///dns-query",
        "https://192.0.2.1/\nquery",
        "https://resolver..example/",
        "https://resolver.example../",
        "https://_resolver.example/",
        "https://-resolver.example/",
        "https://resolver-.example/",
        "https://bücher.example/",
        "https://resolver.example/%",
        "https://resolver.example/%2",
        "https://resolver.example/?x=%GG",
        "https://resolver.example/{raw}",
        r"https://resolver.example/\raw",
        "https://192.0.2.1/%",
    ] {
        assert!(prepare_doh_endpoint(value, 0).is_err(), "{value}");
    }
    assert_eq!(
        prepare_doh_endpoint("https://192.0.2.1/", 53).unwrap_err(),
        DohUriError::PortField
    );
    let oversized_path = format!("https://192.0.2.1/{}", "a".repeat(2_049));
    assert_eq!(
        prepare_doh_endpoint(&oversized_path, 0).unwrap_err(),
        DohUriError::TooLong
    );
    let oversized_uri = format!("https://192.0.2.1/{}", "a".repeat(4_097));
    assert_eq!(
        prepare_doh_endpoint(&oversized_uri, 0).unwrap_err(),
        DohUriError::TooLong
    );
}

#[test]
fn content_length_is_single_decimal_and_bounded_by_the_reader() {
    let mut headers = http::HeaderMap::new();
    assert_eq!(parse_content_length(&headers).unwrap(), None);
    headers.insert(CONTENT_LENGTH, http::HeaderValue::from_static("12"));
    assert_eq!(parse_content_length(&headers).unwrap(), Some(12));
    headers.append(CONTENT_LENGTH, http::HeaderValue::from_static("12"));
    assert_eq!(
        parse_content_length(&headers).unwrap_err(),
        DohFailure::ContentLength
    );
}

#[test]
fn response_media_type_is_single_exact_and_case_insensitive() {
    let mut headers = http::HeaderMap::new();
    assert!(!has_dns_content_type(&headers, false));
    assert!(!has_dns_content_type(&headers, true));
    headers.insert(
        CONTENT_TYPE,
        http::HeaderValue::from_static("Application/DNS-Message"),
    );
    assert!(has_dns_content_type(&headers, false));
    assert!(has_dns_content_type(&headers, true));
    headers.append(
        CONTENT_TYPE,
        http::HeaderValue::from_static("application/dns-message"),
    );
    assert!(!has_dns_content_type(&headers, false));
    assert!(!has_dns_content_type(&headers, true));
    headers.clear();
    headers.insert(
        CONTENT_TYPE,
        http::HeaderValue::from_static("application/dns-message; charset=binary"),
    );
    assert!(!has_dns_content_type(&headers, false));
    assert!(has_dns_content_type(&headers, true));
}

#[test]
fn first_server_frame_requires_semantically_valid_non_ack_settings() {
    let (mut valid, mut valid_signal) = FirstServerSettingsIo::new(tokio::io::empty());
    valid.observe_read(&[0, 0, 0, H2_SETTINGS_FRAME_TYPE, 0, 0, 0, 0, 0]);
    assert_eq!(valid_signal.try_recv(), Ok(()));

    for header in [
        [0, 0, 0, H2_SETTINGS_FRAME_TYPE, 1, 0, 0, 0, 0],
        [0, 0, 1, H2_SETTINGS_FRAME_TYPE, 0, 0, 0, 0, 0],
        [0, 0, 0, 1, 0, 0, 0, 0, 0],
        [0, 0, 0, H2_SETTINGS_FRAME_TYPE, 0, 0, 0, 0, 1],
    ] {
        let (mut observed, mut signal) = FirstServerSettingsIo::new(tokio::io::empty());
        observed.observe_read(&header);
        assert_eq!(
            signal.try_recv(),
            Err(tokio::sync::oneshot::error::TryRecvError::Closed)
        );
    }
}

fn make_future_ca_and_leaf(
    cn: &str,
    dns_name: &str,
) -> (
    String,
    rustls::pki_types::CertificateDer<'static>,
    rustls::pki_types::CertificateDer<'static>,
    rustls::pki_types::PrivateKeyDer<'static>,
) {
    use rcgen::{
        BasicConstraints, CertificateParams, CertifiedIssuer, ExtendedKeyUsagePurpose, IsCa,
        KeyPair, date_time_ymd,
    };
    use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};

    let mut ca_params = CertificateParams::default();
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca_params.not_before = date_time_ymd(2020, 1, 1);
    ca_params.not_after = date_time_ymd(2050, 1, 1);
    ca_params
        .distinguished_name
        .push(rcgen::DnType::CommonName, cn);
    let ca_key = KeyPair::generate().unwrap();
    let issuer = CertifiedIssuer::self_signed(ca_params, ca_key).unwrap();
    let ca_der = issuer.der().clone();
    let ca_b64 = <base64ct::Base64 as base64ct::Encoding>::encode_string(ca_der.as_ref());
    let ca_pem = format!("-----BEGIN CERTIFICATE-----\n{ca_b64}\n-----END CERTIFICATE-----\n");

    let mut leaf_params = CertificateParams::new(vec![dns_name.to_owned()]).unwrap();
    leaf_params.not_before = date_time_ymd(2040, 1, 1);
    leaf_params.not_after = date_time_ymd(2040, 12, 31);
    leaf_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    let leaf_key = KeyPair::generate().unwrap();
    let leaf_cert = leaf_params.signed_by(&leaf_key, &issuer).unwrap();
    (
        ca_pem,
        ca_der,
        leaf_cert.der().clone(),
        PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(leaf_key.serialize_der())),
    )
}

async fn spawn_local_h2_doh_server(
    leaf_der: rustls::pki_types::CertificateDer<'static>,
    leaf_key: rustls::pki_types::PrivateKeyDer<'static>,
    response_body: Vec<u8>,
) -> (SocketAddr, tokio::task::JoinHandle<()>) {
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut server_cfg = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![leaf_der], leaf_key)
        .unwrap();
    server_cfg.alpn_protocols = vec![b"h2".to_vec()];
    let server_cfg = Arc::new(server_cfg);

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = tokio::spawn(async move {
        loop {
            let Ok((tcp, _)) = listener.accept().await else {
                break;
            };
            let cfg = Arc::clone(&server_cfg);
            let body = response_body.clone();
            tokio::spawn(async move {
                let Ok(server_conn) = rustls::ServerConnection::new(cfg) else {
                    return;
                };
                let mut tls = crate::tls_stream::DnsTlsStream::from_server(tcp, server_conn);
                if tls.complete_server_handshake().await.is_err() {
                    return;
                }
                let Ok(mut conn) = h2::server::handshake(tls).await else {
                    return;
                };
                while let Some(Ok((_req, mut respond))) = conn.accept().await {
                    let resp = http::Response::builder()
                        .status(StatusCode::OK)
                        .header(CONTENT_TYPE, "application/dns-message")
                        .body(())
                        .unwrap();
                    if let Ok(mut send) = respond.send_response(resp, false) {
                        let _ = send.send_data(Bytes::from(body.clone()), true);
                    }
                }
            });
        }
    });
    (addr, handle)
}

fn minimal_dns_query_and_reply() -> (Vec<u8>, Vec<u8>) {
    let query = vec![
        0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x03, b'w', b'w', b'w', 0x04, b't', b'e', b's', b't', 0x00, 0x00, 0x01, 0x00, 0x01,
    ];
    let mut reply = query.clone();
    reply[2] = 0x81;
    reply[3] = 0x80;
    reply[7] = 0x01;
    reply.extend_from_slice(&[
        0xc0, 0x0c, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x3c, 0x00, 0x04, 198, 51, 100, 7,
    ]);
    (query, reply)
}

fn build_live_reload_registry(ca_file: &Path) -> std::sync::Arc<crate::live_reload::LiveReloadRegistry> {
    let cfg_json = serde_json::json!({
        "general": {
            "schema": {"major": 1, "minor": 0},
            "ntp": {"enabled": true},
            "trust": {
                "store": "none",
                "caCertFiles": [ca_file.to_string_lossy()],
                "autoReload": true
            }
        },
        "dns": {
            "resolvers": [{"tag": "h", "type": "hosts", "settings": {"entries": {"a.test": "127.0.0.1"}}}],
            "final": "h"
        },
        "inbound": [{
            "tag": "s",
            "protocol": "socks",
            "listen": {"address": "127.0.0.1", "port": 18081},
            "settings": {"versions": ["5"], "udpRelay": false}
        }],
        "outbound": [{"tag": "direct", "protocol": "direct"}],
        "route": {"final": "direct"}
    });
    let plan = weneed_config_adapter::load_core_config_json(&cfg_json.to_string()).unwrap();
    let reg = crate::live_reload::LiveReloadRegistry::new(plan.trust()).unwrap();
    reg.set_ntp_enabled(true);
    reg
}

async fn run_doh_query(
    pool: &DohConnectionPool<u8>,
    key: u8,
    endpoint: &PreparedDohEndpoint,
    addr: SocketAddr,
    query: &[u8],
    cancel_rx: watch::Receiver<bool>,
) -> Result<DohQueryResult, DohQueryError> {
    Box::pin(pool.query(
        key,
        endpoint,
        addr,
        query,
        Instant::now() + Duration::from_secs(5),
        cancel_rx,
    ))
    .await
}

#[tokio::test(flavor = "current_thread")]
async fn fallback_doh_public_webpki_uses_ntp_and_auto_reloads_trust_roots() {
    let tmp_dir = std::env::temp_dir().join(format!(
        "weneed-doh-ntp-roots-{}",
        std::process::id()
    ));
    let _ = std::fs::create_dir_all(&tmp_dir);
    let ca_file = tmp_dir.join("ca.pem");
    let (ca1_pem, _ca1_der, leaf1_der, leaf1_key) =
        make_future_ca_and_leaf("DoH-CA-1", "doh.ntp.test");
    let (ca2_pem, _ca2_der, leaf2_der, leaf2_key) =
        make_future_ca_and_leaf("DoH-CA-2", "doh.ntp.test");
    let (ca3_pem, _ca3_der, _leaf3_der, _leaf3_key) =
        make_future_ca_and_leaf("DoH-CA-3", "doh.ntp.test");
    std::fs::write(&ca_file, &ca1_pem).unwrap();

    let reg = build_live_reload_registry(&ca_file);
    let (query, expected_reply) = minimal_dns_query_and_reply();
    let (addr1, srv1) = spawn_local_h2_doh_server(leaf1_der, leaf1_key, expected_reply.clone()).await;
    let (addr2, srv2) = spawn_local_h2_doh_server(
        leaf2_der.clone(),
        leaf2_key.clone_key(),
        expected_reply.clone(),
    )
    .await;
    let (addr2_fresh, srv2_fresh) =
        spawn_local_h2_doh_server(leaf2_der, leaf2_key, expected_reply.clone()).await;
    let endpoint = prepare_doh_endpoint("https://doh.ntp.test/dns-query", 0).unwrap();

    let pool = {
        let _scope = crate::live_reload::enter_prepare_scope(&reg);
        DohConnectionPool::<u8>::public_webpki_with_network(
            PlatformNetwork::default(),
            CancellationToken::new(),
        )
        .unwrap()
    };
    let (_cancel_tx, cancel_rx) = watch::channel(false);

    // Negative 1: before NTP shift, 2040-valid Leaf1 fails TLS verification.
    let err = run_doh_query(&pool, 1, &endpoint, addr1, &query, cancel_rx.clone())
        .await
        .unwrap_err();
    assert_eq!(err.failure, DohFailure::Tls, "future leaf must fail before NTP clock shift");

    // Positive 1: shift NTP clock into 2040; same pool now verifies Leaf1 and completes DoH H2.
    let target_2040_ms: i64 = 2_223_331_200_000;
    let offset_ms = target_2040_ms - weneed_platform_net::ntp_clock::system_now_unix_ms();
    reg.ntp_clock().apply_sample(offset_ms, target_2040_ms, 5);
    let ok1 = run_doh_query(&pool, 1, &endpoint, addr1, &query, cancel_rx.clone())
        .await
        .expect("fallback DoH pool must accept 2040 leaf after NTP shift");
    assert_eq!(ok1.body, expected_reply);

    // Negative 2: Leaf2 (signed by CA2) fails before CA2 is hot-reloaded.
    let err2 = run_doh_query(&pool, 2, &endpoint, addr2, &query, cancel_rx.clone())
        .await
        .unwrap_err();
    assert_eq!(err2.failure, DohFailure::Tls, "Leaf2 must fail before CA2 autoReload");

    // Positive 2: hot-reload CA file to CA2; SAME pool dynamically trusts Leaf2!
    std::fs::write(&ca_file, &ca2_pem).unwrap();
    let _ = reg.poll_once();
    let ok2 = run_doh_query(&pool, 2, &endpoint, addr2, &query, cancel_rx.clone())
        .await
        .expect("fallback DoH pool must dynamically trust Leaf2 after autoReload");
    assert_eq!(ok2.body, expected_reply);

    // Negative 3: hot-reload CA file to unrelated CA3; fresh full handshake to Leaf2 fails again.
    let gen_before_ca3 = reg.tls_auth_gen_handle().load(Ordering::Acquire);
    std::fs::write(&ca_file, &ca3_pem).unwrap();
    let _ = reg.poll_once();
    assert!(
        reg.tls_auth_gen_handle().load(Ordering::Acquire) > gen_before_ca3,
        "CA3 autoReload must advance tls_auth_gen"
    );
    let err3 = run_doh_query(&pool, 3, &endpoint, addr2_fresh, &query, cancel_rx)
        .await
        .unwrap_err();
    assert_eq!(err3.failure, DohFailure::Tls, "Leaf2 must fail once CA2 is replaced by CA3");

    pool.shutdown().await;
    srv1.abort();
    srv2.abort();
    srv2_fresh.abort();
    let _ = std::fs::remove_dir_all(&tmp_dir);
}

#[tokio::test(flavor = "current_thread")]
async fn fallback_doh_from_roots_uses_ntp_time_provider() {
    let (_ca1_pem, ca1_der, leaf1_der, leaf1_key) =
        make_future_ca_and_leaf("DoH-Explicit-CA", "doh.explicit.test");
    let mut roots = RootCertStore::empty();
    roots.add(ca1_der).unwrap();

    let reg = crate::live_reload::LiveReloadRegistry::new(
        &weneed_config_adapter::NativeTrustPlan::default(),
    )
    .unwrap();
    reg.set_ntp_enabled(true);

    let (query, expected_reply) = minimal_dns_query_and_reply();
    let (addr1, srv1) = spawn_local_h2_doh_server(leaf1_der, leaf1_key, expected_reply.clone()).await;
    let endpoint = prepare_doh_endpoint("https://doh.explicit.test/dns-query", 0).unwrap();

    let pool = {
        let _scope = crate::live_reload::enter_prepare_scope(&reg);
        DohConnectionPool::<u8>::from_roots(
            roots,
            DohTrustIdentity::ConfiguredPemRoots,
            PlatformNetwork::default(),
            CancellationToken::new(),
        )
        .unwrap()
    };
    let (_cancel_tx, cancel_rx) = watch::channel(false);

    // Negative 1: before NTP shift, 2040-valid leaf fails.
    let err_before = run_doh_query(&pool, 1, &endpoint, addr1, &query, cancel_rx.clone())
        .await
        .unwrap_err();
    assert_eq!(err_before.failure, DohFailure::Tls);

    // Positive: shift NTP into 2040 validity window.
    let target_2040_ms: i64 = 2_223_331_200_000;
    let offset_ms = target_2040_ms - weneed_platform_net::ntp_clock::system_now_unix_ms();
    reg.ntp_clock().apply_sample(offset_ms, target_2040_ms, 5);
    let ok = run_doh_query(&pool, 1, &endpoint, addr1, &query, cancel_rx.clone())
        .await
        .expect("from_roots DoH pool must validate cert against NtpTimeProvider");
    assert_eq!(ok.body, expected_reply);

    // Negative 2: shift NTP past 2040-12-31 (to 2045); fresh handshake fails as expired.
    let target_2045_ms: i64 = 2_381_116_800_000;
    let offset_2045 = target_2045_ms - weneed_platform_net::ntp_clock::system_now_unix_ms();
    reg.ntp_clock().apply_sample(offset_2045, target_2045_ms, 5);
    let err_after = run_doh_query(&pool, 2, &endpoint, addr1, &query, cancel_rx)
        .await
        .unwrap_err();
    assert_eq!(err_after.failure, DohFailure::Tls);

    pool.shutdown().await;
    srv1.abort();
}

#[tokio::test(flavor = "current_thread")]
async fn doh_pool_evicts_same_key_on_tls_auth_gen_reload_and_cert_expiry() {
    let tmp_dir = std::env::temp_dir().join(format!(
        "weneed-g09-doh-evict-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&tmp_dir);
    std::fs::create_dir_all(&tmp_dir).unwrap();
    let ca_file = tmp_dir.join("ca.pem");
    let (ca1_pem, _ca1_der, leaf1_der, leaf1_key) =
        make_future_ca_and_leaf("DoH-G09-CA1", "doh.g09.test");
    let (ca2_pem, _ca2_der, _leaf2_der, _leaf2_key) =
        make_future_ca_and_leaf("DoH-G09-CA2", "doh.g09.test");
    std::fs::write(&ca_file, &ca1_pem).unwrap();

    let reg = build_live_reload_registry(&ca_file);
    let target_2040_ms: i64 = 2_223_331_200_000;
    let offset_2040 = target_2040_ms - weneed_platform_net::ntp_clock::system_now_unix_ms();
    reg.ntp_clock().apply_sample(offset_2040, target_2040_ms, 5);

    let (query, expected_reply) = minimal_dns_query_and_reply();
    let (addr1, srv1) = spawn_local_h2_doh_server(leaf1_der, leaf1_key, expected_reply.clone()).await;
    let endpoint = prepare_doh_endpoint("https://doh.g09.test/dns-query", 0).unwrap();

    let pool = {
        let _scope = crate::live_reload::enter_prepare_scope(&reg);
        DohConnectionPool::<u8>::public_webpki_with_network(
            PlatformNetwork::default(),
            CancellationToken::new(),
        )
        .unwrap()
    };
    let (_cancel_tx, cancel_rx) = watch::channel(false);

    // Positive 1: 1st query opens H2 connection; 2nd query on SAME key reuses pooled H2 connection.
    let q1 = run_doh_query(&pool, 1, &endpoint, addr1, &query, cancel_rx.clone())
        .await
        .expect("initial DoH query under CA1 must succeed");
    assert_eq!(q1.body, expected_reply);
    assert_eq!(q1.new_connections, 1);
    let q2 = run_doh_query(&pool, 1, &endpoint, addr1, &query, cancel_rx.clone())
        .await
        .expect("second DoH query must reuse healthy pooled connection");
    assert_eq!(q2.connection_generation, q1.connection_generation);
    assert_eq!(q2.new_connections, 0);

    // Negative 1: hot-reload CA1 -> CA2 (advancing tls_auth_gen); SAME key=1 must immediately
    // evict the pooled connection and force a fresh TLS handshake (failing because CA1 is revoked).
    std::fs::write(&ca_file, &ca2_pem).unwrap();
    let _ = reg.poll_once();
    let err_revoked = run_doh_query(&pool, 1, &endpoint, addr1, &query, cancel_rx.clone())
        .await
        .unwrap_err();
    assert_eq!(
        err_revoked.failure,
        DohFailure::Tls,
        "SAME pool key must evict stale H2 parent and fail fresh handshake after CA revocation"
    );
    assert!(
        err_revoked.retirements.is_some(),
        "stale pooled connection generation must be retired"
    );

    // Positive 2: restore CA1 -> SAME key=1 reconnects fresh and succeeds with a higher generation.
    std::fs::write(&ca_file, &ca1_pem).unwrap();
    let _ = reg.poll_once();
    let q3 = run_doh_query(&pool, 1, &endpoint, addr1, &query, cancel_rx.clone())
        .await
        .expect("restoring CA1 must allow fresh connection on same pool key");
    assert!(q3.connection_generation > q1.connection_generation);
    assert_eq!(q3.new_connections, 1);

    // Negative 2 (RFC 9846 notAfter): shift NTP clock past 2040-12-31 into 2045 without touching CA.
    // SAME key=1 must immediately evict the expired pooled connection and fail fresh handshake!
    let target_2045_ms: i64 = 2_381_116_800_000;
    let offset_2045 = target_2045_ms - weneed_platform_net::ntp_clock::system_now_unix_ms();
    reg.ntp_clock().apply_sample(offset_2045, target_2045_ms, 5);
    let err_expired = run_doh_query(&pool, 1, &endpoint, addr1, &query, cancel_rx)
        .await
        .unwrap_err();
    assert_eq!(
        err_expired.failure,
        DohFailure::Tls,
        "SAME pool key must evict expired-cert H2 parent when NTP passes notAfter"
    );
    assert!(
        err_expired.retirements.is_some(),
        "expired pooled connection generation must be retired"
    );

    pool.shutdown().await;
    srv1.abort();
    let _ = std::fs::remove_dir_all(&tmp_dir);
}
