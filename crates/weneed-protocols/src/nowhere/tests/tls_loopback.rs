// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! End-to-end TLS 1.3 + Morph TCP Portal/Vector loopback and security invariant tests.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};

use serde_json::json;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinSet;
use weneed_nowhere_wire::auth::{
    AuthKeys, AuthRole, AuthTransport, EXPORTER_LABEL, EXPORTER_LEN, SharedKey,
};
use weneed_nowhere_wire::morph::{
    MorphCipher, MorphGrade, MorphPreludePolicy, MorphReplayError, MorphSequence,
    generate_tcp_client_header,
};
use weneed_platform_net::connection_budget::StreamBudget;
use weneed_platform_net::listener_socket::InboundStreamIo;
use weneed_platform_net::ntp_clock::NtpClock;
use weneed_reality_server_flight::CancellationToken;
use weneed_routing_core::{Destination, DomainName, Host, Network};
use weneed_stream_transport::proxy_protocol::InboundEndpointContext;
use zeroize::Zeroizing;

use super::super::address::{encode_tcp_request, expect_setup_ready};
use super::super::morph_tcp::MorphTcpStream;
use super::fixture::{
    GeneratedCert, MorphSpec, POST_FIN_TRAILER, TEST_SHARED_KEY, build_portal_and_services,
    generate_test_cert, make_session_policy, prepare_vector_from_plan, read_exact_boxed,
    read_to_end_boxed, split_external_ready, write_all_boxed,
};
use crate::inbound::{InboundServices, InboundStream};
use crate::raw_tls_async::RawTlsAsyncStream;
use crate::socks_raw_async_session::AsyncRawSocksSessionReport;
use crate::vless_raw_io::VlessRawUploadEnd;
use crate::vless_raw_state::RawSessionFacts;

fn tls_test_config(
    port: u16,
    cert: &GeneratedCert,
    morph: MorphSpec,
    handshake_timeout_secs: u64,
) -> serde_json::Value {
    json!({
        "general": { "schema": { "major": 1, "minor": 0 } },
        "inbound": [{
            "tag": "nw-tls-in",
            "protocol": "nowhere",
            "listen": { "address": "127.0.0.1", "port": port, "networks": ["tcp"] },
            "settings": {
                "carriers": ["tls"],
                "key": TEST_SHARED_KEY,
                "morph": morph.to_server_json()
            },
            "security": {
                "type": "tls",
                "handshakeTimeoutSecs": handshake_timeout_secs,
                "settings": {
                    "certificates": [{ "cert": cert.cert_pem, "key": cert.key_pem }]
                }
            }
        }],
        "outbound": [{
            "tag": "nw-out",
            "protocol": "nowhere",
            "server": { "address": "127.0.0.1", "port": port },
            "settings": {
                "carrier": "tls",
                "key": TEST_SHARED_KEY,
                "morph": morph.to_client_json()
            },
            "security": {
                "type": "tls",
                "settings": {
                    "trust": { "pinnedCertSha256Only": [cert.sha256_hex] }
                }
            }
        }],
        "route": { "final": "nw-out" }
    })
}

fn spawn_tls_portal_listener(
    listener: TcpListener,
    services: Arc<InboundServices>,
    session_timeout: Duration,
    accept_limit: Option<usize>,
    stop: CancellationToken,
) -> tokio::task::JoinHandle<Vec<AsyncRawSocksSessionReport>> {
    let local_addr = listener.local_addr().expect("listener local addr");
    tokio::spawn(async move {
        let mut sessions = JoinSet::new();
        let mut reports = Vec::new();
        let mut accepted_count = 0usize;
        loop {
            if accept_limit.is_some_and(|limit| accepted_count >= limit) {
                break;
            }
            tokio::select! {
                biased;
                () = stop.cancelled() => break,
                Some(joined) = sessions.join_next(), if !sessions.is_empty() => {
                    if let Ok(rep) = joined {
                        reports.push(rep);
                    }
                }
                accepted = listener.accept() => {
                    let Ok((tcp, peer_addr)) = accepted else { break };
                    accepted_count += 1;
                    let svc = Arc::clone(&services);
                    let conn_cancel = stop.clone();
                    sessions.spawn(async move {
                        let observer = svc.registry.register();
                        let streams = StreamBudget::default();
                        let inbound_stream = InboundStream {
                            socket: InboundStreamIo::Tcp(tcp),
                            endpoint: InboundEndpointContext::direct_tcp(local_addr, peer_addr),
                            admitted_at: Instant::now(),
                            policy: make_session_policy(session_timeout),
                            cancellation: &conn_cancel,
                            observer: &observer,
                            streams: &streams,
                            outer_permit: None,
                        };
                        inbound_stream.serve_listener(0, &svc, None).await
                    });
                }
            }
        }
        while let Some(joined) = sessions.join_next().await {
            if let Ok(rep) = joined {
                reports.push(rep);
            }
        }
        reports
    })
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tls_portal_vector_tcp_and_half_close_across_morph_matrix() {
    let cert = generate_test_cert(false);
    let clock = Arc::new(NtpClock::new(false));
    let matrix = [
        MorphSpec::OFF,
        MorphSpec {
            enabled: true,
            grade: "core",
            cipher: "aes-128-ctr",
            prelude: "fade",
        },
        MorphSpec {
            enabled: true,
            grade: "core",
            cipher: "chacha20-ietf",
            prelude: "low7",
        },
        MorphSpec {
            enabled: true,
            grade: "full",
            cipher: "aes-128-ctr",
            prelude: "full8",
        },
        MorphSpec {
            enabled: true,
            grade: "full",
            cipher: "chacha20-ietf",
            prelude: "fade",
        },
    ];

    for spec in matrix {
        let listener = TcpListener::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0))
            .await
            .expect("bind loopback TcpListener");
        let port = listener.local_addr().expect("listener port").port();
        let cfg = tls_test_config(port, &cert, spec, 5);
        let (_portal, services, parsed) =
            build_portal_and_services(&cfg, Duration::from_secs(5), &clock);
        let (vector, _counters) = prepare_vector_from_plan(&parsed, Some(&clock));

        let stop = CancellationToken::new();
        let server_task = spawn_tls_portal_listener(
            listener,
            services,
            Duration::from_secs(5),
            Some(1),
            stop.clone(),
        );

        let target = Destination::new(
            Network::Tcp,
            Host::Domain(DomainName::new("echo.nowhere.test").expect("valid domain")),
            8443,
        );
        let cancel = CancellationToken::new();
        let facts = Arc::new(RawSessionFacts::new());
        let ready = vector
            .connect(
                &target,
                Instant::now() + Duration::from_secs(10),
                &cancel,
                facts,
                None,
            )
            .await
            .expect("Vector TLS connect");
        let (mut reader, mut writer) = split_external_ready(ready);

        let expected_header = b"echo.nowhere.test:8443\n";
        let mut got_header = vec![0u8; expected_header.len()];
        read_exact_boxed(&mut reader, &mut got_header)
            .await
            .expect("read echoed destination header");
        assert_eq!(got_header, expected_header);

        let payload: Vec<u8> = (0usize..16_384)
            .map(|i| u8::try_from(i % 251).expect("mod 251 fits u8"))
            .collect();
        write_all_boxed(&mut writer, &payload[..5_000])
            .await
            .expect("write first chunk");
        write_all_boxed(&mut writer, &payload[5_000..])
            .await
            .expect("write second chunk");

        let mut echoed = vec![0u8; payload.len()];
        read_exact_boxed(&mut reader, &mut echoed)
            .await
            .expect("read echoed payload");
        assert_eq!(echoed, payload);

        let end = writer
            .0
            .finish_upload_boxed()
            .await
            .expect("finish_upload_boxed");
        assert!(
            matches!(end, VlessRawUploadEnd::TlsCloseNotifyFlushed { .. }),
            "expected TlsCloseNotifyFlushed, got {end:?}"
        );

        let tail = read_to_end_boxed(&mut reader)
            .await
            .expect("read post-FIN downlink trailer");
        assert_eq!(tail, POST_FIN_TRAILER);

        let reports = tokio::time::timeout(Duration::from_secs(10), server_task)
            .await
            .expect("server session completed within deadline")
            .expect("join server listener");
        stop.cancel();
        assert_eq!(reports.len(), 1);
        assert!(
            reports[0].result.is_ok(),
            "Portal session must terminate cleanly after bidirectional close_notify: {:?}",
            reports[0].result
        );
    }
}

#[cfg(feature = "udp-relay")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tls_portal_vector_uot_multi_target_and_zero_byte_datagrams() {
    let cert = generate_test_cert(false);
    let clock = Arc::new(NtpClock::new(false));
    let spec = MorphSpec {
        enabled: true,
        grade: "full",
        cipher: "chacha20-ietf",
        prelude: "low7",
    };
    let listener = TcpListener::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0))
        .await
        .expect("bind loopback TcpListener");
    let port = listener.local_addr().expect("listener port").port();
    let cfg = tls_test_config(port, &cert, spec, 5);
    let (_portal, services, parsed) =
        build_portal_and_services(&cfg, Duration::from_secs(5), &clock);
    let (vector, _counters) = prepare_vector_from_plan(&parsed, Some(&clock));

    let stop = CancellationToken::new();
    let server_task = spawn_tls_portal_listener(
        listener,
        services,
        Duration::from_secs(5),
        Some(1),
        stop.clone(),
    );

    let dest_a = Destination::new(
        Network::Udp,
        Host::Domain(DomainName::new("alpha.uot.test").expect("domain a")),
        5353,
    );
    let dest_b = Destination::new(Network::Udp, Host::Ip(IpAddr::V4(Ipv4Addr::LOCALHOST)), 9999);
    let dest_c = Destination::new(Network::Udp, Host::Ip(IpAddr::from([0x26; 16])), 4430);

    let cancel = CancellationToken::new();
    let assoc = vector
        .associate(
            &dest_a,
            true,
            Instant::now() + Duration::from_secs(10),
            &cancel,
            None,
        )
        .await
        .expect("Vector TLS UoT associate");
    let (mut multi_rx, mut multi_tx) = assoc
        .try_into_multi_target()
        .unwrap_or_else(|_| panic!("expected multi-target UoT association"));

    multi_tx
        .send_to(&dest_a, &[])
        .await
        .expect("send 0-byte UoT datagram");
    let (src_a, pkt_a) = multi_rx
        .recv_with_addr()
        .await
        .expect("recv 0-byte UoT datagram");
    assert_eq!(src_a, dest_a);
    assert_eq!(pkt_a.as_slice(), &[] as &[u8]);

    let large: Vec<u8> = (0usize..8_192)
        .map(|i| u8::try_from((i * 13) % 253).expect("fits u8"))
        .collect();
    multi_tx
        .send_to(&dest_b, &large)
        .await
        .expect("send 8192-byte UoT datagram");
    let (src_b, pkt_b) = multi_rx
        .recv_with_addr()
        .await
        .expect("recv 8192-byte UoT datagram");
    assert_eq!(src_b, dest_b);
    assert_eq!(pkt_b, large);

    let v6_payload = vec![0x5a_u8; 512];
    multi_tx
        .send_to(&dest_c, &v6_payload)
        .await
        .expect("send IPv6 target UoT datagram");
    let (src_c, pkt_c) = multi_rx
        .recv_with_addr()
        .await
        .expect("recv IPv6 target UoT datagram");
    assert_eq!(src_c, dest_c);
    assert_eq!(pkt_c, v6_payload);

    multi_tx.close().await.expect("close UoT writer");
    drop(multi_rx);

    stop.cancel();
    let _reports = server_task.await.expect("join UoT server listener");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tls_portal_uncommitted_replay_on_invalid_hello_and_truncation_detection() {
    let cert = generate_test_cert(false);
    let clock = Arc::new(NtpClock::new(false));
    let spec = MorphSpec {
        enabled: true,
        grade: "core",
        cipher: "aes-128-ctr",
        prelude: "fade",
    };
    let listener = TcpListener::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0))
        .await
        .expect("bind loopback TcpListener");
    let addr = listener.local_addr().expect("listener addr");
    let cfg = tls_test_config(addr.port(), &cert, spec, 1);
    let (portal, services, _parsed) =
        build_portal_and_services(&cfg, Duration::from_secs(1), &clock);

    let stop = CancellationToken::new();
    let server_task = spawn_tls_portal_listener(
        listener,
        services,
        Duration::from_secs(3),
        Some(2),
        stop.clone(),
    );

    let shared_key = SharedKey::parse(TEST_SHARED_KEY).expect("valid key");
    let auth_keys = AuthKeys::derive(&shared_key);
    let seq = MorphSequence::new_random().expect("morph sequence");

    // 1. Valid 76B Morph header followed by garbage ClientHello must hold silently until the 1s
    // handshake deadline AND must NOT commit `(identity, counter)` to `portal.replay`.
    let (bad_hdr, _bad_nonce, bad_id, bad_ctr) =
        generate_tcp_client_header(MorphPreludePolicy::Fade, &seq, &portal.morph_keys)
            .expect("generate bad-hello morph header");
    let mut probe = TcpStream::connect(addr).await.expect("connect probe");
    probe
        .write_all(&bad_hdr)
        .await
        .expect("write 76B morph header");
    probe
        .write_all(&[0xff_u8; 48])
        .await
        .expect("write invalid ClientHello");
    probe.flush().await.expect("flush probe");

    let mut sink = [0u8; 16];
    let early = tokio::time::timeout(Duration::from_millis(200), probe.read(&mut sink)).await;
    assert!(
        early.is_err(),
        "Portal must hold silently instead of dropping immediately on invalid ClientHello"
    );
    let settled = tokio::time::timeout(Duration::from_secs(8), probe.read(&mut sink)).await;
    assert!(
        settled.is_ok(),
        "Portal must release silent-hold connection after 1s handshake deadline"
    );
    assert_eq!(
        portal.replay.precheck(bad_id, bad_ctr),
        Ok(()),
        "Pre-TLS failure must never commit (identity, counter) to MorphReplayRegistry"
    );
    drop(probe);

    // 2. Complete a real TLS 1.3 handshake over MorphTcpStream, verify `(ok_id, ok_ctr)` IS
    // committed to `portal.replay`, and then drop the TCP socket abruptly without `close_notify`
    // to verify Portal detects TLS truncation (`report.result.is_err()`).
    let (ok_hdr, ok_nonce, ok_id, ok_ctr) =
        generate_tcp_client_header(MorphPreludePolicy::Fade, &seq, &portal.morph_keys)
            .expect("generate valid morph header");
    let raw_tcp = TcpStream::connect(addr).await.expect("connect raw tcp");
    let morph_io = MorphTcpStream::new_client(
        raw_tcp,
        MorphGrade::Core,
        MorphCipher::Aes128Ctr,
        &portal.morph_keys,
        &ok_hdr,
        &ok_nonce,
    );

    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut roots = rustls::RootCertStore::empty();
    roots.add(cert.cert_der.clone()).expect("add test root");
    let mut client_tls = rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .expect("TLS 1.3 client versions")
        .with_root_certificates(roots)
        .with_no_client_auth();
    client_tls.alpn_protocols = vec![b"nw3".to_vec()];
    let server_name =
        rustls::pki_types::ServerName::try_from("portal.nowhere.test").expect("server name");
    let tls_conn =
        rustls::ClientConnection::new(Arc::new(client_tls), server_name).expect("ClientConnection");
    let mut tls_stream =
        RawTlsAsyncStream::new(morph_io, tls_conn, Arc::new(RawSessionFacts::new()));
    tls_stream
        .complete_handshake()
        .await
        .expect("complete raw TLS 1.3 handshake");

    assert_eq!(
        portal.replay.precheck(ok_id, ok_ctr),
        Err(MorphReplayError::ReplayedOrOutOfWindow),
        "Completed TLS 1.3 handshake must commit (identity, counter) to MorphReplayRegistry"
    );

    let mut exporter = Zeroizing::new([0u8; EXPORTER_LEN]);
    tls_stream
        .inner_ref()
        .export_keying_material(&mut exporter[..], EXPORTER_LABEL, b"")
        .expect("export keying material");
    let auth_frame = auth_keys.compute_frame(AuthRole::Vector, AuthTransport::Tls, &exporter);
    let target = Destination::new(
        Network::Tcp,
        Host::Domain(DomainName::new("trunc.nowhere.test").expect("domain")),
        443,
    );
    let req_bytes = encode_tcp_request(&target).expect("encode tcp request");
    tls_stream
        .write_all(auth_frame.as_bytes())
        .await
        .expect("write auth frame");
    tls_stream
        .write_all(&req_bytes)
        .await
        .expect("write request");
    tls_stream.flush().await.expect("flush request");
    expect_setup_ready(&mut tls_stream)
        .await
        .expect("SetupResult::Ready");
    tls_stream
        .write_all(b"unterminated-payload")
        .await
        .expect("write payload");
    tls_stream.flush().await.expect("flush payload");

    // Drop `tls_stream` directly without calling `shutdown()`, closing TCP without TLS close_notify.
    drop(tls_stream);

    let reports = tokio::time::timeout(Duration::from_secs(10), server_task)
        .await
        .expect("listener drained both sessions within deadline")
        .expect("join server listener");
    stop.cancel();
    assert_eq!(reports.len(), 2);
    assert!(
        reports.iter().all(|rep| rep.result.is_err()),
        "Portal must classify both invalid ClientHello and TCP EOF without TLS close_notify as session errors: {reports:?}"
    );
}
