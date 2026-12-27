// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::*;
use crate::native_socks_transport::NativeSocksWrite;
use crate::hysteria2::protocol::{AUTH_RESPONSE_STATUS, HEADER_AUTH, HEADER_UDP};
use serde_json::json;
use weneed_config_adapter::{OutboundProtocolPlan, parse_native_config_json};

fn parse_hy2_outbound(outbound_val: &serde_json::Value) -> NativeHysteria2OutboundPlan {
    let cfg = parse_native_config_json(
        &json!({
            "general": {"schema": {"major": 1, "minor": 0}},
            "dns": {
                "resolvers": [{"tag": "bootstrap", "type": "udp", "server": {"address": "127.0.0.1", "port": 53}}],
                "final": "bootstrap"
            },
            "inbound": [{
                "tag": "s-in",
                "protocol": "socks",
                "listen": {"address": "127.0.0.1", "port": 1080},
                "settings": {"udpRelay": false}
            }],
            "outbound": [outbound_val],
            "route": {"final": "hy2-test"}
        })
        .to_string(),
    )
    .expect("parse hy2 outbound config");
    match cfg.outbounds()[0].protocol() {
        OutboundProtocolPlan::Hysteria2(p) => p.clone(),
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

async fn serve_mini_hy2_connection(
    incoming: quinn::Incoming,
    password: &'static str,
    stop_conn: CancellationToken,
) {
    let Ok(conn) = incoming.await else { return };
    // Complete the single H3 POST /auth exchange FIRST before entering
    // conn.accept_bi(), avoiding competition with h3::server::Connection.
    let Ok(mut h3_server) =
        h3::server::Connection::<_, Bytes>::new(h3_quinn::Connection::new(conn.clone())).await
    else {
        return;
    };
    let auth_req = tokio::select! {
        () = stop_conn.cancelled() => return,
        res = h3_server.accept() => match res {
            Ok(Some(resolver)) => resolver,
            _ => return,
        },
    };
    let Ok((req, mut stream)) = auth_req.resolve_request().await else {
        return;
    };
    let auth_ok = req
        .headers()
        .get(HEADER_AUTH)
        .and_then(|v| v.to_str().ok())
        == Some(password);
    let status = if auth_ok {
        http::StatusCode::from_u16(AUTH_RESPONSE_STATUS).expect("valid hy2 status")
    } else {
        http::StatusCode::NOT_FOUND
    };
    if let Ok(resp) = http::Response::builder()
        .status(status)
        .header(HEADER_UDP, "true")
        .header(HEADER_CC_RX, "auto")
        .body(())
    {
        let _ = stream.send_response(resp).await;
        let _ = stream.finish().await;
    }
    if !auth_ok {
        return;
    }
    // Keep h3_server alive while serving raw QUIC 0x401 TCP bi-streams.
    let _h3_hold = h3_server;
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
            let Ok(frame_type) = crate::hysteria2::protocol::read_varint(&mut recv).await else {
                return;
            };
            if frame_type != crate::hysteria2::protocol::FRAME_TYPE_TCP_REQUEST {
                return;
            }
            if crate::hysteria2::protocol::read_tcp_request_after_type(&mut recv)
                .await
                .is_err()
            {
                return;
            }
            if crate::hysteria2::protocol::write_tcp_response(&mut send, true, "")
                .await
                .is_err()
            {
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
}

#[path = "tcp_cancellation_tests.rs"]
mod tcp_cancellation;

fn mini_hy2_endpoint() -> quinn::Endpoint {
    use quinn::crypto::rustls::QuicServerConfig;
    use rustls::pki_types::PrivatePkcs8KeyDer;

    let generated = rcgen::generate_simple_self_signed(vec!["hy2.happy.test".to_owned()])
        .expect("generate hy2 test cert");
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
        .expect("bind mini hy2 server")
}

fn spawn_mini_hy2_echo_server(
    password: &'static str,
) -> (
    SocketAddr,
    CancellationToken,
    tokio::task::JoinHandle<()>,
) {
    let endpoint = mini_hy2_endpoint();
    let addr = endpoint.local_addr().expect("hy2 server local addr");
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
            tokio::spawn(serve_mini_hy2_connection(
                incoming,
                password,
                stop_c.clone(),
            ));
        }
        endpoint.close(0u32.into(), b"");
    });
    (addr, stop, task)
}

async fn bind_alternate_blackhole_for_port(
    port: u16,
) -> (std::net::IpAddr, Option<tokio::net::UdpSocket>) {
    // Prefer IPv6 loopback on the same port to exercise RFC 8305 IPv6->IPv4 family failover.
    if let Ok(sock) = tokio::net::UdpSocket::bind((std::net::Ipv6Addr::LOCALHOST, port)).await {
        return (std::net::IpAddr::V6(std::net::Ipv6Addr::LOCALHOST), Some(sock));
    }
    // Fallback for IPv4-only CI runners (Linux/Windows): alternate loopback address.
    let alt_v4 = std::net::Ipv4Addr::new(127, 0, 0, 2);
    if let Ok(sock) = tokio::net::UdpSocket::bind((alt_v4, port)).await {
        return (std::net::IpAddr::V4(alt_v4), Some(sock));
    }
    // Last resort (e.g. IPv4-only macOS without lo0 alias): IPv6 loopback still exercises
    // local-unreachable 0ms advance to IPv4 live_addr.
    (std::net::IpAddr::V6(std::net::Ipv6Addr::LOCALHOST), None)
}

#[tokio::test]
async fn hysteria2_happy_eyeballs_normal_domain_and_port_only_hopping_win_with_zero_leak() {
    let (live_addr, srv_stop, srv_task) = spawn_mini_hy2_echo_server("hy2-secret");
    let (blackhole_ip, _blackhole_sock) =
        bind_alternate_blackhole_for_port(live_addr.port()).await;
    let backend = crate::server_resolution::ServerResolutionBackend::legacy(Arc::new(
        StaticMultiResolver(vec![blackhole_ip, live_addr.ip()]),
    ));

    for port_only_hopping in [false, true] {
        let mut settings = json!({ "password": "hy2-secret" });
        let server_obj = if port_only_hopping {
            settings["hopping"] = json!({
                "ports": [live_addr.port().to_string()],
                "intervalSecs": 60
            });
            json!({ "address": "hy2.happy.test" })
        } else {
            json!({ "address": "hy2.happy.test", "port": live_addr.port() })
        };
        let plan = parse_hy2_outbound(&json!({
            "tag": "hy2-test",
            "protocol": "hysteria2",
            "server": server_obj,
            "security": {
                "type": "tls",
                "settings": { "serverName": "hy2.happy.test", "insecure": true }
            },
            "settings": settings
        }));
        let ep = Hysteria2OutboundEndpoint::prepare(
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
        .expect("prepare hy2 endpoint");

        let cancel = CancellationToken::new();
        let dest = Destination::new(
            weneed_routing_core::Network::Tcp,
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
        .expect("hy2 dial timed out")
        .expect("hy2 Q1 must fail over from blackhole to live peer");

        let msg = b"hy2-he-ok";
        assert_eq!(ready.writer.write(msg).await.expect("hy2 write"), msg.len());
        let mut echoed = [0u8; 32];
        let n = ready.reader.read(&mut echoed).await.expect("hy2 read");
        assert_eq!(&echoed[..n], msg);

        let live_used = ep.inner.memory_budget.used_bytes();
        assert!(live_used > 0, "winning hy2 session must hold its memory reservation");
        // Only the winning connection reservation may remain (no double-charged loser).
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
async fn hysteria2_static_hopping_ips_preserves_single_seed_semantics() {
    let (live_addr, srv_stop, srv_task) = spawn_mini_hy2_echo_server("hy2-hop-ip");
    // Resolver returns two unreachable/non-live candidates; static hopping.ips overrides
    // the target IP directly to 127.0.0.1 and must NOT enter Q1 candidate racing.
    let backend = crate::server_resolution::ServerResolutionBackend::legacy(Arc::new(
        StaticMultiResolver(vec![
            std::net::IpAddr::V6(std::net::Ipv6Addr::LOCALHOST),
            std::net::IpAddr::V4(std::net::Ipv4Addr::new(127, 0, 0, 2)),
        ]),
    ));
    let plan = parse_hy2_outbound(&json!({
        "tag": "hy2-test",
        "protocol": "hysteria2",
        "security": {
            "type": "tls",
            "settings": { "serverName": "hy2.happy.test", "insecure": true }
        },
        "settings": {
            "password": "hy2-hop-ip",
            "hopping": {
                "ips": ["127.0.0.1"],
                "ports": [live_addr.port().to_string()],
                "intervalSecs": 60
            }
        }
    }));
    let ep = Hysteria2OutboundEndpoint::prepare(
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
    .expect("prepare hy2 static hopping.ips endpoint");

    let cancel = CancellationToken::new();
    let dest = Destination::new(
        weneed_routing_core::Network::Tcp,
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
    .expect("hy2 static hopping.ips dial timed out")
    .expect("hy2 static hopping.ips must connect via configured hopping IP");

    let msg = b"hop-ip-ok";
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

#[tokio::test]
async fn hysteria2_happy_eyeballs_memory_limit_degrades_to_serial_and_recovers() {
    let (live_addr, srv_stop, srv_task) = spawn_mini_hy2_echo_server("hy2-serial");
    let (blackhole_ip, _blackhole_sock) =
        bind_alternate_blackhole_for_port(live_addr.port()).await;
    let backend = crate::server_resolution::ServerResolutionBackend::legacy(Arc::new(
        StaticMultiResolver(vec![blackhole_ip, live_addr.ip()]),
    ));

    // Exact cost for one default Hysteria 2 client connection (windows + relay datagrams).
    let windows = weneed_config_adapter::NativeQuicWindowPlan::default()
        .proxy_windows(false, GeneralQuicLimits::default());
    let one_conn_cost = weneed_config_adapter::QuicDatagrams::Relay
        .with_windows(windows.reservation(false, weneed_config_adapter::QuicDatagrams::Disabled));

    let plan = parse_hy2_outbound(&json!({
        "tag": "hy2-test",
        "protocol": "hysteria2",
        "server": { "address": "hy2.happy.test", "port": live_addr.port() },
        "security": {
            "type": "tls",
            "settings": { "serverName": "hy2.happy.test", "insecure": true }
        },
        "settings": { "password": "hy2-serial" }
    }));
    let ep = Hysteria2OutboundEndpoint::prepare(
        &plan,
        crate::quic_endpoint::QuicEndpointPrepareContext {
            dial_options: None,
            platform: PlatformNetwork::default()
                .with_phase_timeouts(None, Some(Duration::from_millis(1500))),
            counters: Arc::new(RawCounters::default()),
            resolution_backend: Some(backend),
            selector: Arc::new(weneed_routing_core::FirstAddress),
            general_quic: NativeQuicGeneralPlan::default(),
            quic_limits: GeneralQuicLimits {
                max_memory_bytes: one_conn_cost,
                ..GeneralQuicLimits::default()
            },
        },
    )
    .expect("prepare tight hy2 endpoint");

    let cancel = CancellationToken::new();
    let dest = Destination::new(
        weneed_routing_core::Network::Tcp,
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
    .expect("hy2 tight-memory dial timed out")
    .expect("hy2 must degrade to serial under 1x memory budget and succeed on candidate 2");

    let msg = b"hy2-serial-ok";
    assert_eq!(ready.writer.write(msg).await.expect("write"), msg.len());
    let mut echoed = [0u8; 32];
    let n = ready.reader.read(&mut echoed).await.expect("read");
    assert_eq!(&echoed[..n], msg);
    assert_eq!(ep.inner.memory_budget.snapshot().rejected_total, 0);
    assert_eq!(ep.inner.memory_budget.used_bytes(), one_conn_cost);

    drop(ready);
    ep.shutdown().await;
    assert_eq!(ep.inner.memory_budget.used_bytes(), 0);
    let snap = ep.transport_snapshot();
    assert!(snap.clean(), "{snap:?}");

    srv_stop.cancel();
    let _ = srv_task.await;
}

#[test]
fn hysteria2_realm_plan_preserves_non_q1_branch() {
    let plan = parse_hy2_outbound(&json!({
        "tag": "hy2-test",
        "protocol": "hysteria2",
        "security": {
            "type": "tls",
            "settings": { "serverName": "realm.example.test", "insecure": true }
        },
        "settings": {
            "password": "pw",
            "realm": {
                "serverUrl": "https://realm.example.test",
                "realmId": "0123456789abcdef0123456789abcdef",
                "token": "test-token",
                "stunServers": ["127.0.0.1:3478"]
            }
        }
    }));
    assert!(plan.realm().is_some());
    assert!(plan.endpoint().is_none());
}
