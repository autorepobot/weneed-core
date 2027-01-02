// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! End-to-end QUIC v1 + Morph UDP Portal/Vector loopback, fragmented `DATAGRAM`
//! reassembly, Stream 0 pipelining, multi-port `HoppingUdpSocket` rotation, and
//! `pinnedCertSha256Only` expired-certificate pooling tests.

mod hops;

use std::net::{IpAddr, Ipv4Addr, SocketAddr, UdpSocket as StdUdpSocket};
use std::sync::Arc;
use std::time::{Duration, Instant};

use quinn::crypto::rustls::QuicClientConfig;
use serde_json::json;
use weneed_nowhere_wire::auth::{
    AuthKeys, AuthRole, AuthTransport, EXPORTER_LABEL, EXPORTER_LEN, SharedKey,
};
use weneed_platform_net::connection_budget::ConnectionBudget;
use weneed_platform_net::ntp_clock::NtpClock;
use weneed_quic_transport::runtime::SessionOwners;
use weneed_quic_transport::{QuicMemoryBudget, QuicTransportSnapshot};
use weneed_reality_server_flight::CancellationToken;
use weneed_routing_core::{Destination, DomainName, Host, Network};
use zeroize::Zeroizing;

use super::super::address::{encode_tcp_request, expect_setup_ready};
use super::super::quic::configure_endpoint_config;
use super::super::{Portal, prepare_nowhere_quic_endpoint, run_nowhere_quic_endpoint};
use super::fixture::{
    GeneratedCert, MorphSpec, POST_FIN_TRAILER, TEST_SHARED_KEY, build_portal_and_services,
    build_portal_and_services_with_udp_log, generate_test_cert, prepare_vector_from_plan,
    read_exact_boxed, read_to_end_boxed, split_external_ready, write_all_boxed,
};
use crate::inbound::{BoundDatagram, InboundServices};
use crate::vless_raw_io::VlessRawUploadEnd;
use crate::vless_raw_state::RawSessionFacts;

pub(super) fn bind_nonblocking_udp() -> BoundDatagram {
    let sock = StdUdpSocket::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0))
        .expect("bind loopback UDP socket");
    sock.set_nonblocking(true)
        .expect("set UDP socket nonblocking");
    let local_addr = sock.local_addr().expect("UDP local_addr");
    BoundDatagram {
        socket: sock,
        local_addr,
        access_control: None,
    }
}

pub(super) fn quic_test_config(
    ports: &[u16],
    cert: &GeneratedCert,
    morph: MorphSpec,
    hopping: Option<serde_json::Value>,
) -> serde_json::Value {
    let listen_entries: Vec<serde_json::Value> = ports
        .iter()
        .map(|&p| json!({ "address": "127.0.0.1", "port": p, "networks": ["udp"] }))
        .collect();
    let mut out_settings = serde_json::Map::new();
    out_settings.insert("carrier".to_owned(), json!("quic"));
    out_settings.insert("key".to_owned(), json!(TEST_SHARED_KEY));
    out_settings.insert("morph".to_owned(), morph.to_client_json());
    if let Some(hop) = hopping {
        out_settings.insert("hopping".to_owned(), hop);
    }

    let mut out_obj = serde_json::Map::new();
    out_obj.insert("tag".to_owned(), json!("nw-out"));
    out_obj.insert("protocol".to_owned(), json!("nowhere"));
    if out_settings.get("hopping").is_none() {
        out_obj.insert(
            "server".to_owned(),
            json!({ "address": "127.0.0.1", "port": ports[0] }),
        );
    }
    out_obj.insert("settings".to_owned(), serde_json::Value::Object(out_settings));
    out_obj.insert(
        "security".to_owned(),
        json!({
            "type": "tls",
            "settings": {
                "trust": { "pinnedCertSha256Only": [cert.sha256_hex] }
            }
        }),
    );

    json!({
        "general": { "schema": { "major": 1, "minor": 0 } },
        "inbound": [{
            "tag": "nw-quic-in",
            "protocol": "nowhere",
            "listen": listen_entries,
            "settings": {
                "carriers": ["quic"],
                "key": TEST_SHARED_KEY,
                "morph": morph.to_server_json()
            },
            "security": {
                "type": "tls",
                "settings": {
                    "certificates": [{ "cert": cert.cert_pem, "key": cert.key_pem }]
                }
            }
        }],
        "outbound": [serde_json::Value::Object(out_obj)],
        "route": { "final": "nw-out" }
    })
}

pub(super) fn spawn_quic_portal(
    portal: Arc<Portal>,
    bound: Vec<BoundDatagram>,
    services: Arc<InboundServices>,
) -> (
    CancellationToken,
    CancellationToken,
    tokio::task::JoinHandle<()>,
) {
    spawn_with_reports(portal, bound, services, None)
}

pub(super) fn spawn_with_reports(
    portal: Arc<Portal>,
    bound: Vec<BoundDatagram>,
    services: Arc<InboundServices>,
    reports: Option<Arc<dyn super::super::QuicFlowReports>>,
) -> (
    CancellationToken,
    CancellationToken,
    tokio::task::JoinHandle<()>,
) {
    let primary_local = bound[0].local_addr;
    let (endpoint, primary_acl, per_conn_cost) =
        prepare_nowhere_quic_endpoint(&portal, bound, &services, 64)
            .expect("prepare_nowhere_quic_endpoint");
    let accept_stop = CancellationToken::new();
    let stop = CancellationToken::new();
    let accept_c = accept_stop.clone();
    let stop_c = stop.clone();
    let budget = ConnectionBudget::new(128);
    let mem_budget = QuicMemoryBudget::new(512 * 1024 * 1024);
    let services = match reports {
        Some(sink) => super::super::QuicListenerServices::observed(services, sink),
        None => super::super::QuicListenerServices::from(services),
    };
    let handle = tokio::spawn(async move {
        run_nowhere_quic_endpoint(
            portal,
            endpoint,
            primary_acl,
            per_conn_cost,
            primary_local,
            services,
            budget,
            64,
            mem_budget,
            accept_c,
            stop_c,
        )
        .await;
    });
    (accept_stop, stop, handle)
}

pub(super) fn snapshot_owners(owners: &SessionOwners) -> QuicTransportSnapshot {
    let mut snap = None;
    owners.include_snapshot(&mut snap);
    snap.unwrap_or_default()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn quic_portal_vector_streams_and_fragmented_datagrams_across_morph_matrix() {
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
        let bound = bind_nonblocking_udp();
        let port = bound.local_addr.port();
        let cfg = quic_test_config(&[port], &cert, spec, None);
        let (portal, services, parsed) =
            build_portal_and_services(&cfg, Duration::from_secs(5), &clock);
        let (accept_stop, stop, server_handle) = spawn_quic_portal(portal, vec![bound], services);

        let (vector, _counters) = prepare_vector_from_plan(&parsed, Some(&clock));
        let mut owners = SessionOwners::default();
        vector
            .register_pool(&mut owners)
            .expect("register QUIC session pool");

        let vector = Arc::new(vector);
        let mut stream_tasks = Vec::new();
        for idx in 0u16..3 {
            let vec_ref = Arc::clone(&vector);
            stream_tasks.push(tokio::spawn(async move {
                let target = Destination::new(
                    Network::Tcp,
                    Host::Domain(DomainName::new("mux.nowhere.test").expect("domain")),
                    9000 + idx,
                );
                let cancel = CancellationToken::new();
                let ready = vec_ref
                    .connect(
                        &target,
                        Instant::now() + Duration::from_secs(10),
                        &cancel,
                        Arc::new(RawSessionFacts::new()),
                        None,
                    )
                    .await
                    .expect("Vector QUIC connect");
                let (mut reader, mut writer) = split_external_ready(ready);

                let expected_hdr = format!("mux.nowhere.test:{}\n", 9000 + idx);
                let mut got_hdr = vec![0u8; expected_hdr.len()];
                read_exact_boxed(&mut reader, &mut got_hdr)
                    .await
                    .expect("read header");
                assert_eq!(got_hdr, expected_hdr.as_bytes());

                let data: Vec<u8> = (0usize..12_000)
                    .map(|i| u8::try_from((i + usize::from(idx)) % 251).expect("fits u8"))
                    .collect();
                write_all_boxed(&mut writer, &data)
                    .await
                    .expect("write stream data");
                let mut echoed = vec![0u8; data.len()];
                read_exact_boxed(&mut reader, &mut echoed)
                    .await
                    .expect("read echoed stream data");
                assert_eq!(echoed, data);

                let end = writer
                    .0
                    .finish_upload_boxed()
                    .await
                    .expect("finish_upload_boxed");
                assert!(
                    matches!(end, VlessRawUploadEnd::RequestTerminalFlushed { .. }),
                    "expected RequestTerminalFlushed, got {end:?}"
                );
                let tail = read_to_end_boxed(&mut reader)
                    .await
                    .expect("read post-FIN trailer");
                assert_eq!(tail, POST_FIN_TRAILER);
            }));
        }
        for task in stream_tasks {
            task.await.expect("multiplexed QUIC stream task succeeded");
        }

        // Exercise QUIC UDP DATAGRAM association: 0-byte, IPv6, and 32,769-byte fragmented datagram.
        let dest_dom = Destination::new(
            Network::Udp,
            Host::Domain(DomainName::new("frag.nowhere.test").expect("domain")),
            5353,
        );
        let dest_v6 = Destination::new(Network::Udp, Host::Ip(IpAddr::from([0x2a; 16])), 7777);
        let cancel = CancellationToken::new();
        let assoc = vector
            .associate(
                &dest_dom,
                true,
                Instant::now() + Duration::from_secs(10),
                &cancel,
                None,
            )
            .await
            .expect("Vector QUIC UDP associate");
        let (mut udp_rx, mut udp_tx) = assoc
            .try_into_multi_target()
            .unwrap_or_else(|_| panic!("expected multi-target QUIC UDP association"));

        udp_tx
            .send_to(&dest_dom, &[])
            .await
            .expect("send 0-byte QUIC UDP datagram");
        let (src0, pkt0) = tokio::time::timeout(Duration::from_secs(10), udp_rx.recv_with_addr())
            .await
            .expect("0-byte QUIC UDP reply within deadline")
            .expect("recv 0-byte QUIC UDP datagram");
        assert_eq!(src0, dest_dom);
        assert_eq!(pkt0.as_slice(), &[] as &[u8]);

        let fragmented: Vec<u8> = (0usize..32_769)
            .map(|i| u8::try_from((i * 17 + 3) % 253).expect("fits u8"))
            .collect();
        udp_tx
            .send_to(&dest_v6, &fragmented)
            .await
            .expect("send 32769-byte fragmented QUIC UDP datagram");
        let (src_frag, pkt_frag) =
            tokio::time::timeout(Duration::from_secs(10), udp_rx.recv_with_addr())
                .await
                .expect("32769-byte fragmented QUIC UDP reply within deadline")
                .expect("recv 32769-byte fragmented QUIC UDP datagram");
        assert_eq!(src_frag, dest_v6);
        assert_eq!(pkt_frag, fragmented);

        udp_tx.close().await.expect("close QUIC UDP writer");
        drop(udp_rx);

        let snap = snapshot_owners(&owners);
        assert_eq!(
            snap.connections_established, 1,
            "All multiplexed TCP and UDP flows must share one pooled QUIC session"
        );

        owners.shutdown(Duration::from_secs(2)).await;
        accept_stop.cancel();
        stop.cancel();
        server_handle.await.expect("join QUIC Portal task");
    }
}

pub(super) async fn raw_client(
    cert: &GeneratedCert,
    server_addr: SocketAddr,
) -> (
    quinn::Endpoint,
    quinn::Connection,
    weneed_nowhere_wire::auth::AuthFrame,
) {
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut roots = rustls::RootCertStore::empty();
    roots.add(cert.cert_der.clone()).expect("add test root");
    let mut tls = rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .expect("TLS 1.3 versions")
        .with_root_certificates(roots)
        .with_no_client_auth();
    tls.alpn_protocols = vec![b"nw3".to_vec()];
    let quic_crypto = QuicClientConfig::try_from(tls).expect("QuicClientConfig");
    let client_cfg = quinn::ClientConfig::new(Arc::new(quic_crypto));

    let client_sock = StdUdpSocket::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0))
        .expect("bind raw client UDP");
    client_sock
        .set_nonblocking(true)
        .expect("set raw client UDP nonblocking");
    let mut ep_cfg = quinn::EndpointConfig::default();
    configure_endpoint_config(&mut ep_cfg, false).expect("configure_endpoint_config");
    let client_ep = quinn::Endpoint::new(ep_cfg, None, client_sock, Arc::new(quinn::TokioRuntime))
        .expect("create raw Quinn client endpoint");

    let conn = client_ep
        .connect_with(client_cfg, server_addr, "portal.nowhere.test")
        .expect("start Quinn connect")
        .await
        .expect("complete Quinn handshake");

    let mut exporter = Zeroizing::new([0u8; EXPORTER_LEN]);
    conn.export_keying_material(&mut exporter[..], EXPORTER_LABEL, b"")
        .expect("export QUIC keying material");
    let shared_key = SharedKey::parse(TEST_SHARED_KEY).expect("valid key");
    let auth_frame = AuthKeys::derive(&shared_key).compute_frame(
        AuthRole::Vector,
        AuthTransport::Quic,
        &exporter,
    );
    (client_ep, conn, auth_frame)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn quic_portal_accepts_pipelined_stream_zero_auth_and_request() {
    let cert = generate_test_cert(false);
    let clock = Arc::new(NtpClock::new(false));
    let bound = bind_nonblocking_udp();
    let server_addr = bound.local_addr;
    let cfg = quic_test_config(&[server_addr.port()], &cert, MorphSpec::OFF, None);
    let (portal, services, _parsed) =
        build_portal_and_services(&cfg, Duration::from_secs(5), &clock);
    let (observer, mut receipts) = super::quic_receipts::observe(&services);
    let (accept_stop, stop, server_handle) =
        spawn_with_reports(portal, vec![bound], services, Some(observer.clone()));
    let (client_ep, conn, auth_frame) = raw_client(&cert, server_addr).await;
    let target = Destination::new(
        Network::Tcp,
        Host::Domain(DomainName::new("pipelined.nowhere.test").expect("domain")),
        443,
    );
    let req_bytes = encode_tcp_request(&target).expect("encode request");

    // Open Stream 0 and write `[AuthFrame || Request::Tcp]` together without early FIN.
    let (mut send0, mut recv0) = conn.open_bi().await.expect("open Stream 0");
    assert_eq!(u64::from(send0.id()), 0);
    let mut pipelined = Vec::with_capacity(auth_frame.as_bytes().len() + req_bytes.len());
    pipelined.extend_from_slice(auth_frame.as_bytes());
    pipelined.extend_from_slice(&req_bytes);
    send0
        .write_all(&pipelined)
        .await
        .expect("write pipelined AuthFrame + Request");

    expect_setup_ready(&mut recv0)
        .await
        .expect("Stream 0 SetupResult::Ready");
    let expected_hdr = b"pipelined.nowhere.test:443\n";
    let mut got_hdr = vec![0u8; expected_hdr.len()];
    recv0
        .read_exact(&mut got_hdr)
        .await
        .expect("read Stream 0 destination header");
    assert_eq!(got_hdr, expected_hdr);

    tokio::time::timeout(
        Duration::from_secs(45),
        super::quic_receipts::reset_sibling(&conn, &req_bytes, expected_hdr, &mut receipts),
    )
    .await
    .expect("sibling reset deadline");

    send0
        .write_all(b"stream-zero-payload")
        .await
        .expect("write Stream 0 payload");
    let mut echoed = [0u8; 19];
    recv0
        .read_exact(&mut echoed)
        .await
        .expect("read Stream 0 echoed payload");
    assert_eq!(&echoed, b"stream-zero-payload");

    send0.finish().expect("finish Stream 0 send half");
    let tail = recv0
        .read_to_end(1024)
        .await
        .expect("read Stream 0 post-FIN trailer");
    assert_eq!(tail, POST_FIN_TRAILER);
    super::quic_receipts::pipelined(&mut receipts, expected_hdr.len()).await;

    conn.close(0u32.into(), b"");
    client_ep.wait_idle().await;
    accept_stop.cancel();
    stop.cancel();
    server_handle.await.expect("join QUIC Portal task");
    observer.assert_joined(2);
}

fn assert_sequenced_hop_zero_loss_and_cid_rotation(
    morph_enabled: bool,
    sent_seqs: &[u32],
    arrived_seqs: &[u32],
    echoed_seqs: &[u32],
    sockets_opened: usize,
    stats: &quinn::ConnectionStats,
) {
    let echoed_set: std::collections::HashSet<u32> = echoed_seqs.iter().copied().collect();
    assert_eq!(
        echoed_set.len(),
        echoed_seqs.len(),
        "duplicate echoed sequence observed (morph={morph_enabled}): {echoed_seqs:?}",
    );
    let missing_downlink: Vec<u32> = arrived_seqs
        .iter()
        .copied()
        .filter(|s| !echoed_set.contains(s))
        .collect();
    assert!(
        missing_downlink.is_empty(),
        "zero downlink loss required across QUIC port hopping (morph={morph_enabled}): missing_downlink={missing_downlink:?}, arrived={arrived_seqs:?}, echoed={echoed_seqs:?}",
    );
    let arrived_set: std::collections::HashSet<u32> = arrived_seqs.iter().copied().collect();
    let missing_uplink: Vec<u32> = sent_seqs
        .iter()
        .copied()
        .filter(|s| !arrived_set.contains(s))
        .collect();
    assert!(
        missing_uplink.is_empty(),
        "zero uplink datagram loss required across proactive QUIC hopping (morph={morph_enabled}): missing_uplink={missing_uplink:?}, sockets_opened={sockets_opened}",
    );
    assert_eq!(sent_seqs.len(), arrived_seqs.len(), "extra or missing uplink datagrams");
    assert_eq!(sent_seqs.len(), echoed_seqs.len(), "extra or missing downlink datagrams");
    assert!(
        stats.frame_tx.path_challenge >= 2,
        "QUIC hopping must pre-validate each candidate socket via PATH_CHALLENGE across >= 2 hops (morph={morph_enabled}, path_challenge={})",
        stats.frame_tx.path_challenge
    );
    assert!(
        stats.frame_tx.retire_connection_id >= 2,
        "QUIC hopping must rotate remote CIDs across >= 2 rebinds (morph={morph_enabled}, retire_connection_id={})",
        stats.frame_tx.retire_connection_id
    );
    assert!(
        stats.frame_tx.ping >= 2,
        "QUIC hopping must emit proactive commit PING frames across >= 2 rebinds (morph={morph_enabled}, ping={})",
        stats.frame_tx.ping
    );
}

async fn run_sequenced_quic_multi_port_hopping_case(spec: MorphSpec) {
    const PROBE_SUFFIX: &[u8; 12] = b"-nw3-hop-seq";
    let cert = generate_test_cert(false);
    let clock = Arc::new(NtpClock::new(false));
    let bound_a = bind_nonblocking_udp();
    let bound_b = bind_nonblocking_udp();
    let bound_c = bind_nonblocking_udp();
    let port_a = bound_a.local_addr.port();
    let port_b = bound_b.local_addr.port();
    let port_c = bound_c.local_addr.port();

    let hopping = json!({
        "ips": ["127.0.0.1"],
        "ports": [port_a.to_string(), port_b.to_string(), port_c.to_string()],
        "intervalSecs": 5
    });
    let cfg = quic_test_config(&[port_a, port_b, port_c], &cert, spec, Some(hopping));
    let (portal, services, parsed, udp_log) =
        build_portal_and_services_with_udp_log(&cfg, Duration::from_secs(5), &clock, true);
    let arrived_log = udp_log.expect("sequenced UDP arrival log");
    let (accept_stop, stop, server_handle) =
        spawn_quic_portal(portal, vec![bound_a, bound_b, bound_c], services);

    let (vector, _counters) = prepare_vector_from_plan(&parsed, Some(&clock));
    let mut owners = SessionOwners::default();
    vector
        .register_pool(&mut owners)
        .expect("register hopping QUIC pool");
    let client = vector.quic_client_for_test().expect("QUIC carrier");
    let mut pending_endpoint = client.observe_next_endpoint();

    let target1 = Destination::new(
        Network::Tcp,
        Host::Domain(DomainName::new("hop-before.nowhere.test").expect("domain")),
        443,
    );
    let cancel = CancellationToken::new();
    let ready1 = vector
        .connect(
            &target1,
            Instant::now() + Duration::from_secs(10),
            &cancel,
            Arc::new(RawSessionFacts::new()),
            None,
        )
        .await
        .expect("initial connect over hopping QUIC");
    let (mut r1, mut w1) = split_external_ready(ready1);
    write_all_boxed(&mut w1, b"before-hop")
        .await
        .expect("write before hop");
    w1.0.finish_upload_boxed().await.expect("finish stream 1");
    let all1 = read_to_end_boxed(&mut r1).await.expect("read stream 1");
    assert_eq!(all1, b"hop-before.nowhere.test:443\nbefore-hop|after-fin");
    drop((r1, w1));

    let probe_dest = Destination::new(
        Network::Udp,
        Host::Domain(DomainName::new("hop-probe.nowhere.test").expect("domain")),
        5353,
    );
    let assoc = vector
        .associate(
            &probe_dest,
            true,
            Instant::now() + Duration::from_secs(10),
            &cancel,
            None,
        )
        .await
        .expect("associate UDP probe over hopping QUIC");
    let (mut probe_rx, mut probe_tx) = assoc
        .try_into_multi_target()
        .unwrap_or_else(|_| panic!("expected multi-target QUIC UDP association"));

    let hop_deadline = tokio::time::Instant::now() + Duration::from_secs(35);
    let mut next_seq: u32 = 1;
    let mut sent_seqs = Vec::new();
    let mut echoed_seqs = Vec::new();
    let endpoint = pending_endpoint.try_recv().expect("established QUIC endpoint");
    let mut hops = hops::Hops::new(endpoint.local_addr().expect("initial local address"));

    loop {
        // Opening a socket starts path validation. Only a committed candidate replaces
        // the endpoint's active socket, and a failed candidate can also retire a CID.
        hops.before_probe(endpoint.local_addr().expect("active local address"), next_seq);
        let seq = next_seq;
        next_seq += 1;
        let mut payload = [0u8; 16];
        payload[..4].copy_from_slice(&seq.to_be_bytes());
        payload[4..].copy_from_slice(PROBE_SUFFIX);
        sent_seqs.push(seq);
        tokio::time::timeout_at(hop_deadline, probe_tx.send_to(&probe_dest, &payload))
            .await
            .expect("hop probe send deadline")
            .expect("send sequenced hop probe datagram");

        let tick_deadline = tokio::time::Instant::now() + Duration::from_millis(120);
        while let Ok(received) =
            tokio::time::timeout_at(tick_deadline, probe_rx.recv_with_addr()).await
        {
            let (src, echoed) = received.expect("recv sequenced hop probe datagram");
            assert_eq!(src, probe_dest);
            assert_eq!(echoed.len(), 16);
            assert_eq!(&echoed[4..], PROBE_SUFFIX);
            let echoed_seq = u32::from_be_bytes([echoed[0], echoed[1], echoed[2], echoed[3]]);
            assert!(echoed_seq > 0 && echoed_seq <= seq, "unsent probe {echoed_seq}");
            echoed_seqs.push(echoed_seq);
            hops.echoed(echoed_seq);
        }

        if hops.confirmed() >= 2 {
            break;
        }
        assert!(
            tokio::time::Instant::now() < hop_deadline,
            "expected two committed paths with fresh echoes (morph={}, sockets_opened={}, {hops:?})",
            spec.enabled,
            snapshot_owners(&owners).sockets_opened,
        );
    }
    drop(endpoint);

    // The arrival log can itself lag the sender. Drain against the sent set.
    let drain_deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    while echoed_seqs.len() < sent_seqs.len() {
        let Ok(received) =
            tokio::time::timeout_at(drain_deadline, probe_rx.recv_with_addr()).await
        else {
            break;
        };
        let (src, echoed) = received.expect("drain trailing sequenced hop probe");
        assert_eq!(src, probe_dest);
        assert_eq!(echoed.len(), 16);
        assert_eq!(&echoed[4..], PROBE_SUFFIX);
        let echoed_seq = u32::from_be_bytes([echoed[0], echoed[1], echoed[2], echoed[3]]);
        echoed_seqs.push(echoed_seq);
    }

    let arrived_seqs = arrived_log
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .clone();
    let stats = hops::settled_stats(client, drain_deadline).await;
    assert_sequenced_hop_zero_loss_and_cid_rotation(
        spec.enabled,
        &sent_seqs,
        &arrived_seqs,
        &echoed_seqs,
        snapshot_owners(&owners).sockets_opened,
        &stats,
    );

    probe_tx.close().await.expect("close hop probe UDP writer");
    drop((probe_rx, probe_tx));

    let target2 = Destination::new(
        Network::Tcp,
        Host::Domain(DomainName::new("hop-after.nowhere.test").expect("domain")),
        8443,
    );
    let ready2 = vector
        .connect(
            &target2,
            Instant::now() + Duration::from_secs(10),
            &cancel,
            Arc::new(RawSessionFacts::new()),
            None,
        )
        .await
        .expect("post-hop connect on same pooled QUIC session");
    let (mut r2, mut w2) = split_external_ready(ready2);
    write_all_boxed(&mut w2, b"after-hop")
        .await
        .expect("write after hop");
    w2.0.finish_upload_boxed().await.expect("finish stream 2");
    let all2 = read_to_end_boxed(&mut r2).await.expect("read stream 2");
    assert_eq!(all2, b"hop-after.nowhere.test:8443\nafter-hop|after-fin");
    drop((r2, w2));

    let snap = snapshot_owners(&owners);
    assert_eq!(
        snap.connections_established, 1,
        "QUIC session must survive multi-hop port rotation without reconnecting (morph={})",
        spec.enabled
    );
    assert!(
        snap.sockets_opened >= 3,
        "expected >= 3 physical sockets opened across >= 2 consecutive hops (morph={}, got {})",
        spec.enabled,
        snap.sockets_opened
    );

    owners.shutdown(Duration::from_secs(2)).await;
    let closed_snap = snapshot_owners(&owners);
    assert_eq!(
        closed_snap.sockets_closed, closed_snap.sockets_opened,
        "all opened client UDP sockets must be closed on pool shutdown (morph={}, snap={closed_snap:?})",
        spec.enabled
    );
    assert!(
        closed_snap.clean(),
        "pool transport snapshot must be completely clean after hopping shutdown (morph={}, snap={closed_snap:?})",
        spec.enabled
    );
    accept_stop.cancel();
    stop.cancel();
    server_handle.await.expect("join hopping QUIC Portal task");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn quic_port_hopping_preserves_streams_and_datagrams() {
    let morph_on = MorphSpec {
        enabled: true,
        grade: "full",
        cipher: "chacha20-ietf",
        prelude: "low7",
    };
    tokio::join!(
        run_sequenced_quic_multi_port_hopping_case(morph_on),
        run_sequenced_quic_multi_port_hopping_case(MorphSpec::OFF),
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn quic_multi_port_hopping_with_morph_udp_rotates_sockets_cleanly() {
    let morph_on = MorphSpec {
        enabled: true,
        grade: "full",
        cipher: "chacha20-ietf",
        prelude: "low7",
    };
    run_sequenced_quic_multi_port_hopping_case(morph_on).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn quic_port_hopping_unreachable_candidate_rolls_back_without_datagram_loss() {
    const PROBE_SUFFIX: &[u8; 12] = b"-nw3-bh-prob";
    let cert = generate_test_cert(false);
    let clock = Arc::new(NtpClock::new(false));
    let morph_on = MorphSpec {
        enabled: true,
        grade: "full",
        cipher: "chacha20-ietf",
        prelude: "low7",
    };

    // Gatekeeper relay forwards ONLY the initial client UDP port to `portal_port` and silently
    // blackholes all subsequent candidate client ports so every post-handshake hop undergoes a
    // real `3 * PTO` candidate validation timeout and clean rollback.
    let bound_portal = bind_nonblocking_udp();
    let portal_port = bound_portal.local_addr.port();
    let gate_relay = Arc::new(
        tokio::net::UdpSocket::bind("127.0.0.1:0")
            .await
            .expect("bind gatekeeper relay"),
    );
    let gate_port = gate_relay.local_addr().expect("gate addr").port();
    let gate_stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let gate_stop_worker = Arc::clone(&gate_stop);
    let gate_relay_worker = Arc::clone(&gate_relay);
    let portal_addr: std::net::SocketAddr =
        format!("127.0.0.1:{portal_port}").parse().expect("portal addr");
    let dropped_candidate_packets = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let dropped_worker = Arc::clone(&dropped_candidate_packets);
    let gate_task = tokio::spawn(async move {
        let backend = Arc::new(
            tokio::net::UdpSocket::bind("127.0.0.1:0")
                .await
                .expect("bind gate backend"),
        );
        let mut admitted_client: Option<std::net::SocketAddr> = None;
        let mut up_buf = vec![0u8; 4096];
        let mut down_buf = vec![0u8; 4096];
        while !gate_stop_worker.load(std::sync::atomic::Ordering::Acquire) {
            tokio::select! {
                res = tokio::time::timeout(Duration::from_millis(50), gate_relay_worker.recv_from(&mut up_buf)) => {
                    let Ok(Ok((len, src))) = res else { continue; };
                    let allowed = *admitted_client.get_or_insert(src);
                    if src == allowed {
                        let _ = backend.send_to(&up_buf[..len], portal_addr).await;
                    } else {
                        dropped_worker.fetch_add(1, std::sync::atomic::Ordering::AcqRel);
                    }
                }
                res = tokio::time::timeout(Duration::from_millis(50), backend.recv_from(&mut down_buf)) => {
                    let Ok(Ok((len, _))) = res else { continue; };
                    if let Some(dst) = admitted_client {
                        let _ = gate_relay_worker.send_to(&down_buf[..len], dst).await;
                    }
                }
            }
        }
    });

    let hopping_gate = json!({
        "ips": ["127.0.0.1"],
        "ports": [gate_port.to_string()],
        "intervalSecs": 5
    });
    let cfg = quic_test_config(&[portal_port], &cert, morph_on, Some(hopping_gate));
    let (portal, services, parsed, udp_log) =
        build_portal_and_services_with_udp_log(&cfg, Duration::from_secs(5), &clock, true);
    let arrived_log = udp_log.expect("sequenced UDP arrival log");
    let (accept_stop, stop, server_handle) =
        spawn_quic_portal(portal, vec![bound_portal], services);

    let (vector, _counters) = prepare_vector_from_plan(&parsed, Some(&clock));
    let mut owners = SessionOwners::default();
    vector
        .register_pool(&mut owners)
        .expect("register gate-blackholed hopping QUIC pool");
    let client = vector.quic_client_for_test().expect("QUIC carrier");
    let mut pending_endpoint = client.observe_next_endpoint();

    let cancel = CancellationToken::new();
    let probe_dest = Destination::new(
        Network::Udp,
        Host::Domain(DomainName::new("hop-blackhole.nowhere.test").expect("domain")),
        5353,
    );
    let assoc = vector
        .associate(
            &probe_dest,
            true,
            Instant::now() + Duration::from_secs(10),
            &cancel,
            None,
        )
        .await
        .expect("associate UDP over gatekeeper QUIC");
    let (mut probe_rx, mut probe_tx) = assoc
        .try_into_multi_target()
        .unwrap_or_else(|_| panic!("expected multi-target QUIC UDP association"));

    let deadline = Instant::now() + Duration::from_secs(20);
    let mut next_seq: u32 = 1;
    let mut sent_seqs = Vec::new();
    let mut echoed_seqs = std::collections::HashSet::new();
    let endpoint = pending_endpoint.try_recv().expect("established QUIC endpoint");
    let initial = endpoint.local_addr().expect("initial local address");
    let mut hops = hops::Hops::new(initial);
    loop {
        hops.before_probe(endpoint.local_addr().expect("active local address"), next_seq);
        let mut payload = [0u8; 16];
        payload[..4].copy_from_slice(&next_seq.to_be_bytes());
        payload[4..].copy_from_slice(PROBE_SUFFIX);
        sent_seqs.push(next_seq);
        next_seq += 1;
        probe_tx
            .send_to(&probe_dest, &payload)
            .await
            .expect("send continuous datagram during blackholed candidate");

        let tick_end = tokio::time::Instant::now() + Duration::from_millis(30);
        while let Ok(received) =
            tokio::time::timeout_at(tick_end, probe_rx.recv_with_addr()).await
        {
            let (_src, echoed) = received.expect("recv echoed datagram");
            let echoed_seq = u32::from_be_bytes([echoed[0], echoed[1], echoed[2], echoed[3]]);
            echoed_seqs.insert(echoed_seq);
            hops.echoed(echoed_seq);
        }

        let stats = client
            .active_connection_stats()
            .await
            .expect("active QUIC stats");
        if snapshot_owners(&owners).sockets_opened >= 2
            && dropped_candidate_packets.load(std::sync::atomic::Ordering::Acquire) >= 2
            && stats.frame_tx.retire_connection_id >= 1
        {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "blackholed candidate did not time out after 3 * PTO and retire burned CID within deadline (opened={}, dropped_probes={}, retire_cid={})",
            snapshot_owners(&owners).sockets_opened,
            dropped_candidate_packets.load(std::sync::atomic::Ordering::Acquire),
            stats.frame_tx.retire_connection_id
        );
    }

    assert_eq!(hops.confirmed(), 0, "unreachable candidates cannot confirm a hop");
    assert_eq!(endpoint.local_addr().expect("retained local address"), initial);
    drop(endpoint);
    let drain_end = tokio::time::Instant::now() + Duration::from_secs(1);
    while echoed_seqs.len() < sent_seqs.len() {
        let Ok(received) = tokio::time::timeout_at(drain_end, probe_rx.recv_with_addr()).await
        else {
            break;
        };
        let (_src, echoed) = received.expect("drain echoed datagram");
        echoed_seqs.insert(u32::from_be_bytes([
            echoed[0], echoed[1], echoed[2], echoed[3],
        ]));
    }
    let arrived_count = arrived_log
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .len();
    assert_eq!(arrived_count, sent_seqs.len());
    assert_eq!(echoed_seqs.len(), sent_seqs.len());
    probe_tx.close().await.expect("close probe writer");
    drop((probe_rx, probe_tx));

    let tcp_target = Destination::new(
        Network::Tcp,
        Host::Domain(DomainName::new("after-blackhole.nowhere.test").expect("domain")),
        443,
    );
    let ready = vector
        .connect(
            &tcp_target,
            Instant::now() + Duration::from_secs(10),
            &cancel,
            Arc::new(RawSessionFacts::new()),
            None,
        )
        .await
        .expect("TCP stream after blackhole candidate rollback");
    let (mut r, mut w) = split_external_ready(ready);
    write_all_boxed(&mut w, b"still-alive")
        .await
        .expect("write TCP after rollback");
    w.0.finish_upload_boxed().await.expect("finish TCP");
    let got = read_to_end_boxed(&mut r).await.expect("read TCP");
    assert_eq!(got, b"after-blackhole.nowhere.test:443\nstill-alive|after-fin");
    drop((r, w));
    assert_eq!(snapshot_owners(&owners).connections_established, 1);

    owners.shutdown(Duration::from_secs(2)).await;
    let final_snap = snapshot_owners(&owners);
    assert_eq!(
        final_snap.sockets_closed, final_snap.sockets_opened,
        "all opened client UDP sockets must be closed after blackhole fallback shutdown: {final_snap:?}"
    );
    assert!(
        final_snap.clean(),
        "pool transport snapshot must be completely clean after blackhole fallback shutdown: {final_snap:?}"
    );

    gate_stop.store(true, std::sync::atomic::Ordering::Release);
    let _ = gate_task.await;
    accept_stop.cancel();
    stop.cancel();
    server_handle.await.expect("join gatekeeper Portal task");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn quic_pinned_cert_sha256_only_reuses_pooled_session_with_expired_certificate() {
    let expired_cert = generate_test_cert(true);
    let clock = Arc::new(NtpClock::new(false));
    let bound = bind_nonblocking_udp();
    let port = bound.local_addr.port();
    let cfg = quic_test_config(&[port], &expired_cert, MorphSpec::OFF, None);
    let (portal, services, parsed) =
        build_portal_and_services(&cfg, Duration::from_secs(5), &clock);
    let (accept_stop, stop, server_handle) = spawn_quic_portal(portal, vec![bound], services);

    let (vector, _counters) = prepare_vector_from_plan(&parsed, Some(&clock));
    let mut owners = SessionOwners::default();
    vector
        .register_pool(&mut owners)
        .expect("register QUIC pool with expired pinned cert");

    let cancel = CancellationToken::new();
    for round in 0u16..2 {
        let target = Destination::new(
            Network::Tcp,
            Host::Domain(DomainName::new("expired-pin.nowhere.test").expect("domain")),
            443 + round,
        );
        let ready = vector
            .connect(
                &target,
                Instant::now() + Duration::from_secs(10),
                &cancel,
                Arc::new(RawSessionFacts::new()),
                None,
            )
            .await
            .expect("connect with expired pinnedCertSha256Only cert");
        let (mut r, mut w) = split_external_ready(ready);
        write_all_boxed(&mut w, b"pin-ok")
            .await
            .expect("write payload");
        w.0.finish_upload_boxed().await.expect("finish upload");
        let got = read_to_end_boxed(&mut r).await.expect("read echoed bytes");
        let expected = format!("expired-pin.nowhere.test:{}\npin-ok|after-fin", 443 + round);
        assert_eq!(got, expected.as_bytes());
    }

    let snap = snapshot_owners(&owners);
    assert_eq!(
        snap.connections_established, 1,
        "pinnedCertSha256Only must skip peer NotAfter expiry tracking so pooled QUIC session is reused"
    );

    owners.shutdown(Duration::from_secs(2)).await;
    accept_stop.cancel();
    stop.cancel();
    server_handle.await.expect("join QUIC Portal task");
}
