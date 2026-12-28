// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::*;
use crate::native_socks_transport::NativeSocksWrite;
use serde_json::json;
use weneed_config_adapter::OutboundProtocolPlan;
use weneed_routing_core::Network;

fn parse_tuic_outbound(outbound: &serde_json::Value) -> NativeTuicOutboundPlan {
    let cfg = weneed_config_adapter::parse_native_config_json(
        &json!({
            "general": {"schema": {"major": 1, "minor": 0}},
            "inbound": [{"tag": "in", "protocol": "socks", "listen": {"address": "127.0.0.1", "port": 1080}}],
            "outbound": [outbound],
            "route": {"final": outbound["tag"]}
        })
        .to_string(),
    )
    .expect("parse tuic outbound config");
    match cfg.outbounds()[0].protocol() {
        OutboundProtocolPlan::Tuic(p) => p.clone(),
        _ => unreachable!(),
    }
}

struct StaticMultiResolver(Vec<std::net::IpAddr>);

impl weneed_routing_core::Resolver for StaticMultiResolver {
    fn lookup(
        &self,
        _domain: &weneed_routing_core::DomainName,
        query: weneed_routing_core::ResolveQuery,
    ) -> Result<Vec<std::net::IpAddr>, weneed_routing_core::ResolveError> {
        let out: Vec<std::net::IpAddr> = self
            .0
            .iter()
            .copied()
            .filter(|ip| {
                if query == weneed_routing_core::ResolveQuery::IPV4 {
                    ip.is_ipv4()
                } else if query == weneed_routing_core::ResolveQuery::IPV6 {
                    ip.is_ipv6()
                } else {
                    true
                }
            })
            .collect();
        if out.is_empty() {
            Err(weneed_routing_core::ResolveError::EmptyResponse)
        } else {
            Ok(out)
        }
    }
}

async fn serve_mini_tuic_connection(incoming: quinn::Incoming, stop_conn: CancellationToken) {
    let Ok(conn) = incoming.await else { return };
    // Drain client Authenticate uni-stream(s) cleanly.
    let uni_conn = conn.clone();
    let uni_stop = stop_conn.clone();
    let uni_task = tokio::spawn(async move {
        loop {
            let mut recv = tokio::select! {
                () = uni_stop.cancelled() => break,
                res = uni_conn.accept_uni() => match res {
                    Ok(r) => r,
                    Err(_) => break,
                },
            };
            let mut discard = [0u8; 128];
            let _ = recv.read(&mut discard).await;
        }
    });
    loop {
        let accepted = tokio::select! {
            () = stop_conn.cancelled() => break,
            res = conn.accept_bi() => match res {
                Ok(pair) => pair,
                Err(_) => break,
            },
        };
        let (mut send, mut recv) = accepted;
        tokio::spawn(async move {
            // Read TUIC Connect header: [VER, CMD_CONNECT, ATYP=0x01(IPv4), 4B IP, 2B port]
            let mut hdr = [0u8; 9];
            if recv.read_exact(&mut hdr).await.is_err() {
                return;
            }
            let mut buf = [0u8; 256];
            if let Ok(Some(n)) = recv.read(&mut buf).await
                && n > 0
            {
                let _ = send.write_all(&buf[..n]).await;
            }
            let _ = send.finish();
        });
    }
    uni_task.abort();
}

fn local_tuic_listener() -> quinn::Endpoint {
    use quinn::crypto::rustls::QuicServerConfig;
    use rustls::pki_types::PrivatePkcs8KeyDer;

    let generated = rcgen::generate_simple_self_signed(vec!["tuic.happy.test".to_owned()])
        .expect("generate tuic test cert");
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut srv_tls = rustls::ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .expect("tls 1.3")
        .with_no_client_auth()
        .with_single_cert(
            vec![generated.cert.der().clone()],
            PrivatePkcs8KeyDer::from(generated.signing_key.serialize_der()).into(),
        )
        .expect("server cert");
    srv_tls.alpn_protocols = vec![b"h3".to_vec()];
    let srv_cfg = quinn::ServerConfig::with_crypto(Arc::new(
        QuicServerConfig::try_from(srv_tls).expect("quinn server crypto"),
    ));
    quinn::Endpoint::server(srv_cfg, (std::net::Ipv4Addr::LOCALHOST, 0).into())
        .expect("bind mini tuic server")
}

fn spawn_mini_tuic_echo_server() -> (SocketAddr, CancellationToken, tokio::task::JoinHandle<()>) {
    let endpoint = local_tuic_listener();
    let addr = endpoint.local_addr().expect("tuic server local addr");
    let stop = CancellationToken::new();
    let stop_c = stop.clone();
    let task = tokio::spawn(async move {
        loop {
            let incoming = tokio::select! {
                () = stop_c.cancelled() => break,
                inc = endpoint.accept() => match inc {
                    Some(inc) => inc,
                    None => break,
                },
            };
            tokio::spawn(serve_mini_tuic_connection(incoming, stop_c.clone()));
        }
        endpoint.close(0u32.into(), b"");
    });
    (addr, stop, task)
}

async fn bind_alternate_blackhole_for_port(
    port: u16,
) -> (std::net::IpAddr, Option<tokio::net::UdpSocket>) {
    if let Ok(sock) = tokio::net::UdpSocket::bind((std::net::Ipv6Addr::LOCALHOST, port)).await {
        return (std::net::IpAddr::V6(std::net::Ipv6Addr::LOCALHOST), Some(sock));
    }
    let alt_v4 = std::net::Ipv4Addr::new(127, 0, 0, 2);
    if let Ok(sock) = tokio::net::UdpSocket::bind((alt_v4, port)).await {
        return (std::net::IpAddr::V4(alt_v4), Some(sock));
    }
    (std::net::IpAddr::V6(std::net::Ipv6Addr::LOCALHOST), None)
}

#[tokio::test]
async fn tuic_happy_eyeballs_domain_and_port_only_hopping_win_with_zero_leak() {
    let (live_addr, srv_stop, srv_task) = spawn_mini_tuic_echo_server();
    let (blackhole_ip, _blackhole_sock) =
        bind_alternate_blackhole_for_port(live_addr.port()).await;
    let backend = crate::server_resolution::ServerResolutionBackend::legacy(Arc::new(
        StaticMultiResolver(vec![blackhole_ip, live_addr.ip()]),
    ));

    for port_only_hopping in [false, true] {
        let mut settings = json!({
            "uuid": "11111111-2222-3333-4444-555555555555",
            "password": "tuic-secret",
            "zeroRttHandshake": true
        });
        let server_obj = if port_only_hopping {
            settings["hopping"] = json!({
                "ports": [live_addr.port().to_string()],
                "intervalSecs": 60
            });
            json!({ "address": "tuic.happy.test" })
        } else {
            json!({ "address": "tuic.happy.test", "port": live_addr.port() })
        };
        let plan = parse_tuic_outbound(&json!({
            "tag": "tuic-he",
            "protocol": "tuic",
            "server": server_obj,
            "security": {
                "type": "tls",
                "settings": { "serverName": "tuic.happy.test", "insecure": true }
            },
            "settings": settings
        }));
        let ep = TuicOutboundEndpoint::prepare(
            &plan,
            crate::quic_endpoint::QuicEndpointPrepareContext {
                dial_options: None,
                platform: PlatformNetwork::default(),
                counters: Arc::new(RawCounters::default()),
                resolution_backend: Some(backend.clone()),
                selector: Arc::new(weneed_routing_core::FirstAddress),
                general_quic: NativeQuicGeneralPlan::default(),
                quic_limits: GeneralQuicLimits {
                    max_memory_bytes: 256 * 1024 * 1024,
                    ..GeneralQuicLimits::default()
                },
            },
        )
        .expect("prepare tuic endpoint");

        let cancel = CancellationToken::new();
        let dest = Destination::new(
            Network::Tcp,
            weneed_routing_core::Host::Ip(std::net::Ipv4Addr::LOCALHOST.into()),
            80,
        );
        let mut ready = tokio::time::timeout(
            Duration::from_secs(15),
            ep.begin_scoped(
                &dest,
                Instant::now() + Duration::from_secs(12),
                &cancel,
                Arc::new(RawSessionFacts::new()),
                None,
            ),
        )
        .await
        .expect("tuic dial timed out")
        .expect("tuic Q1 must fail over from blackhole to live peer");

        let msg = b"tuic-he-ok";
        assert_eq!(ready.writer.write(msg).await.expect("tuic write"), msg.len());
        let mut echoed = [0u8; 32];
        let n = ready.reader.read(&mut echoed).await.expect("tuic read");
        assert_eq!(&echoed[..n], msg);

        let live_used = ep.inner.memory_budget.used_bytes();
        assert!(live_used > 0, "winning tuic session must hold its memory reservation");
        assert!(
            live_used <= 64 * 1024 * 1024,
            "unexpectedly high live memory budget (possible loser leak): {live_used}"
        );

        drop(ready);
        ep.shutdown().await;
        assert_eq!(ep.inner.memory_budget.used_bytes(), 0);
        let snap = ep.transport_snapshot();
        assert!(snap.clean(), "port_only_hopping={port_only_hopping}: {snap:?}");
    }

    srv_stop.cancel();
    let _ = srv_task.await;
}

#[tokio::test]
async fn tuic_static_hopping_ips_preserves_single_seed_semantics() {
    let (live_addr, srv_stop, srv_task) = spawn_mini_tuic_echo_server();
    let backend = crate::server_resolution::ServerResolutionBackend::legacy(Arc::new(
        StaticMultiResolver(vec![
            std::net::IpAddr::V6(std::net::Ipv6Addr::LOCALHOST),
            std::net::IpAddr::V4(std::net::Ipv4Addr::new(127, 0, 0, 2)),
        ]),
    ));
    let plan = parse_tuic_outbound(&json!({
        "tag": "tuic-hop-ips",
        "protocol": "tuic",
        "security": {
            "type": "tls",
            "settings": { "serverName": "tuic.happy.test", "insecure": true }
        },
        "settings": {
            "uuid": "11111111-2222-3333-4444-555555555555",
            "password": "tuic-secret",
            "hopping": {
                "ips": ["127.0.0.1"],
                "ports": [live_addr.port().to_string()],
                "intervalSecs": 60
            }
        }
    }));
    let ep = TuicOutboundEndpoint::prepare(
        &plan,
        crate::quic_endpoint::QuicEndpointPrepareContext {
            dial_options: None,
            platform: PlatformNetwork::default(),
            counters: Arc::new(RawCounters::default()),
            resolution_backend: Some(backend),
            selector: Arc::new(weneed_routing_core::FirstAddress),
            general_quic: NativeQuicGeneralPlan::default(),
            quic_limits: GeneralQuicLimits::default(),
        },
    )
    .expect("prepare tuic static hopping.ips endpoint");

    let cancel = CancellationToken::new();
    let dest = Destination::new(
        Network::Tcp,
        weneed_routing_core::Host::Ip(std::net::Ipv4Addr::LOCALHOST.into()),
        80,
    );
    let mut ready = tokio::time::timeout(
        Duration::from_secs(15),
        ep.begin_scoped(
            &dest,
            Instant::now() + Duration::from_secs(12),
            &cancel,
            Arc::new(RawSessionFacts::new()),
            None,
        ),
    )
    .await
    .expect("tuic static hopping.ips dial timed out")
    .expect("tuic static hopping.ips must connect via configured hopping IP");

    let msg = b"tuic-hop-ok";
    assert_eq!(ready.writer.write(msg).await.expect("write"), msg.len());
    let mut echoed = [0u8; 32];
    let n = ready.reader.read(&mut echoed).await.expect("read");
    assert_eq!(&echoed[..n], msg);

    drop(ready);
    ep.shutdown().await;
    let snap = ep.transport_snapshot();
    assert!(snap.clean(), "{snap:?}");
    assert_eq!(
        snap.sockets_opened, 1,
        "static hopping.ips must preserve single-seed dial without racing: {snap:?}"
    );

    srv_stop.cancel();
    let _ = srv_task.await;
}

fn single_slot_endpoint(addr: SocketAddr, encoding: &str) -> TuicOutboundEndpoint {
    let plan = parse_tuic_outbound(&json!({
        "tag": "tuic-slots",
        "protocol": "tuic",
        "server": {"address": "127.0.0.1", "port": addr.port()},
        "security": {
            "type": "tls",
            "settings": {"serverName": "tuic.happy.test", "insecure": true}
        },
        "settings": {
            "uuid": "11111111-2222-3333-4444-555555555555",
            "password": "local-fixture",
            "udpEncoding": encoding,
            "quic": {"maxOpenStreams": 1}
        }
    }));
    TuicOutboundEndpoint::prepare(
        &plan,
        crate::quic_endpoint::QuicEndpointPrepareContext {
            dial_options: None,
            platform: PlatformNetwork::default(),
            counters: Arc::new(RawCounters::default()),
            resolution_backend: None,
            selector: Arc::new(weneed_routing_core::FirstAddress),
            general_quic: NativeQuicGeneralPlan::default(),
            quic_limits: GeneralQuicLimits::default(),
        },
    )
    .expect("local endpoint")
}

async fn accept_authenticated(server: &quinn::Endpoint) -> quinn::Connection {
    let conn = server
        .accept()
        .await
        .expect("incoming")
        .await
        .expect("handshake");
    let mut auth = conn.accept_uni().await.expect("authentication stream");
    let message = auth.read_to_end(256).await.expect("authentication and FIN");
    assert_eq!(message.len(), 50, "complete TUIC authentication frame");
    assert_eq!(
        &message[..2],
        &[
            crate::tuic::protocol::TUIC_VERSION,
            crate::tuic::protocol::CMD_AUTHENTICATE
        ]
    );
    conn
}

#[tokio::test]
async fn concurrent_grants_expand_the_pool_and_reuse_released_capacity() {
    tokio::time::timeout(Duration::from_secs(60), async {
        let server = local_tuic_listener();
        let endpoint = single_slot_endpoint(server.local_addr().expect("listener address"), "native");
        let deadline = Instant::now() + Duration::from_secs(45);
        let cancel = CancellationToken::new();
        let acquire = || endpoint.get_or_connect(false, deadline, &cancel, None);
        let accept = async {
            [
                accept_authenticated(&server).await,
                accept_authenticated(&server).await,
            ]
        };
        let (first, second, connections) = tokio::join!(acquire(), acquire(), accept);
        let (session, first_grant) = first.expect("first grant");
        let (other, second_grant) = second.expect("second grant");
        assert!(
            !Arc::ptr_eq(&session, &other),
            "a full parent cannot be reused"
        );
        assert_eq!(endpoint.transport_snapshot().streams, 2);
        let retained = Arc::clone(&first_grant);
        drop(first_grant);
        assert_eq!(session.active_ops.load(Ordering::Acquire), 1);
        drop(retained);
        assert_eq!(session.active_ops.load(Ordering::Acquire), 0);
        assert_eq!(endpoint.transport_snapshot().streams, 1);
        let (reused, lease) = acquire().await.expect("reclaimed grant");
        assert!(Arc::ptr_eq(&session, &reused));
        assert_eq!(session.active_ops.load(Ordering::Acquire), 1);
        cancel.cancel();
        assert!(acquire().await.is_err());
        assert_eq!(endpoint.transport_snapshot().streams, 2);
        drop((lease, second_grant, session, reused, other));
        assert_eq!(endpoint.transport_snapshot().streams, 0);
        server.close(0u32.into(), b"complete");
        drop(connections);
        endpoint.shutdown().await;
        server.wait_idle().await;
        assert!(endpoint.transport_snapshot().clean());
    })
    .await
    .expect("local session grants and retirement must converge");
}

fn check_half_ownership<R, W>(
    endpoint: &TuicOutboundEndpoint,
    session: &PooledSession,
    (reader, writer): (R, W),
    reader_first: bool,
) {
    let assert_slots = |expected| {
        let snapshot = endpoint.transport_snapshot();
        assert_eq!(snapshot.streams, expected, "{snapshot:?}");
        assert_eq!(session.active_ops.load(Ordering::Acquire) as usize, expected);
        assert_eq!(snapshot.connections_established, 1, "{snapshot:?}");
    };
    assert_slots(1);
    if reader_first {
        drop(reader);
        assert_slots(1);
        drop(writer);
    } else {
        drop(writer);
        assert_slots(1);
        drop(reader);
    }
    assert_slots(0);
}

async fn exercise_relay_halves(encoding: &str) {
    let server = local_tuic_listener();
    let endpoint = single_slot_endpoint(server.local_addr().expect("local address"), encoding);
    let deadline = Instant::now() + Duration::from_secs(45);
    let cancel = CancellationToken::new();
    let (initial, peer) = tokio::join!(
        endpoint.get_or_connect(false, deadline, &cancel, None),
        accept_authenticated(&server)
    );
    let (session, grant) = initial.expect("authenticated session");
    drop(grant);
    let host = weneed_routing_core::Host::Ip(std::net::Ipv4Addr::LOCALHOST.into());
    for reader_first in [true, false] {
        if encoding == "native" {
            let stream = endpoint
                .begin_scoped(
                    &Destination::new(Network::Tcp, host.clone(), 80),
                    deadline,
                    &cancel,
                    Arc::new(RawSessionFacts::new()),
                    None,
                )
                .await
                .expect("TCP relay");
            check_half_ownership(
                &endpoint,
                &session,
                (stream.reader, stream.writer),
                reader_first,
            );
        }
        #[cfg(feature = "udp-relay")]
        for multi in [false, true] {
            let datagrams = endpoint
                .open_udp_with_mode(
                    &Destination::new(Network::Udp, host.clone(), 53),
                    multi,
                    deadline,
                    &cancel,
                    None,
                )
                .await
                .expect("UDP relay");
            if multi {
                let pair = datagrams
                    .try_into_multi_target()
                    .map_err(|_| encoding)
                    .expect("missing multi-target support");
                check_half_ownership(&endpoint, &session, pair, reader_first);
            } else {
                check_half_ownership(&endpoint, &session, datagrams.split(), reader_first);
            }
        }
    }
    drop(session);
    server.close(0u32.into(), b"complete");
    drop(peer);
    endpoint.shutdown().await;
    server.wait_idle().await;
    assert!(endpoint.transport_snapshot().clean());
}

#[tokio::test]
async fn real_relay_halves_hold_the_only_slot_until_the_last_drop() {
    tokio::time::timeout(Duration::from_secs(90), async {
        exercise_relay_halves("native").await;
        #[cfg(feature = "udp-relay")]
        for encoding in ["quic", "sing-UoTv1", "sing-UoTv2"] {
            exercise_relay_halves(encoding).await;
        }
    })
    .await
    .expect("real TUIC halves and transport cleanup must converge");
}
