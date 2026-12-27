// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::RawEndpoint;
use crate::vless_raw_io::RawIo;
use crate::vless_raw_state::{RawCounters, RawSessionFacts, VlessRawFailure};
use crate::xhttp_h1_packet_outbound::Redial;
use crate::xhttp_h2_outbound::{Dial, SlotKind};
use crate::xhttp_tcp_tasks::XhttpTcpTasks;
use crate::{CancellationToken, PlatformNetwork};
use base64ct::Encoding as _;
use bytes::Bytes;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinSet;
use weneed_stream_transport::reality_async::RustlsAsyncStream;

const WAIT: Duration = Duration::from_secs(8);
const NAME: &str = "edge.example";
type ServerTls = RustlsAsyncStream<rustls::ServerConnection, TcpStream>;
type Received = Arc<Mutex<Vec<(usize, Vec<u8>)>>>;

fn material(alpn: &[&[u8]]) -> (Arc<rustls::ServerConfig>, String) {
    let cert = rcgen::generate_simple_self_signed(vec![NAME.to_owned()]).unwrap();
    let mut server = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_protocol_versions(&[&rustls::version::TLS13])
    .unwrap()
    .with_no_client_auth()
    .with_single_cert(
        vec![cert.cert.der().clone()],
        rustls::pki_types::PrivatePkcs8KeyDer::from(cert.signing_key.serialize_der()).into(),
    )
    .unwrap();
    server.alpn_protocols = alpn.iter().map(|p| p.to_vec()).collect();
    server.send_tls13_tickets = 0;
    let der = base64ct::Base64::encode_string(cert.cert.der().as_ref());
    (
        Arc::new(server),
        format!("-----BEGIN CERTIFICATE-----\n{der}\n-----END CERTIFICATE-----\n"),
    )
}

fn endpoint(
    address: SocketAddr,
    version: &str,
    fingerprint: &str,
    ca: &str,
    tfo: bool,
) -> RawEndpoint {
    let xmux = if version == "h1" {
        serde_json::json!({"maxEntries":1,"maxConnectionsPerEntry":6})
    } else {
        serde_json::json!({"maxConnections":2,"maxStreamsPerConnection":4,"scaleUpStreams":0})
    };
    let mut settings = serde_json::json!({"path":"/browser-profile/","httpVersion":version,
        "mode":if version=="h1" {"packet-up"} else {"stream-one"},"xmux":xmux});
    if version == "h1" {
        settings["packetUp"] = serde_json::json!({"maxEachPostBytes":64,"minPostsIntervalMs":0});
    }
    let cfg=weneed_config_adapter::parse_native_config_json(&serde_json::json!({
        "general":{"schema":{"major":1,"minor":0}},
        "inbound":[{"tag":"in","protocol":"socks","listen":{"address":"127.0.0.1","port":1080}}],
        "outbound":[{"tag":"out","protocol":"vless","server":{"address":address.ip().to_string(),"port":address.port()},
            "settings":{"uuid":"00112233-4455-6677-8899-aabbccddeeff"},
            "security":{"type":"tls","settings":{"serverName":NAME,"fingerprint":fingerprint,
                "trust":{"caCerts":[ca]},"alpn":["h2","http/1.1"]}},
            "transport":{"type":"xhttp","settings":settings}}],
        "route":{"final":"out"}
    }).to_string()).unwrap();
    let network = PlatformNetwork::default().with_outbound_dial(
        weneed_platform_net::platform_network::OutboundDialConfig {
            tcp_fast_open: Some(tfo),
            ..Default::default()
        },
    );
    RawEndpoint::prepare(
        &cfg.outbounds()[0],
        crate::vless_raw_native::RawEndpointPrepareContext {
            platform: network,
            download_platform: None,
            client: None,
            counters: Arc::new(RawCounters::default()),
            resolution_backend: None,
            selector: Arc::new(weneed_routing_core::FirstAddress),
            ws_domain_mode: crate::vless_raw_native::WsDomainResolutionMode::Startup,
            quic_general: weneed_config_adapter::NativeQuicGeneralPlan::default(),
            quic_limits: weneed_config_adapter::GeneralQuicLimits::default(),
            resource_budgets: None,
            runtime: None,
        },
    )
    .unwrap()
}

async fn serve_h1(stream: ServerTls, id: usize, log: Received) {
    let mut stream = BufReader::new(stream);
    loop {
        let mut head = String::new();
        if !matches!(stream.read_line(&mut head).await,Ok(n) if n!=0) {
            break;
        }
        assert!(head.starts_with("POST /browser-profile/"));
        let mut length = None;
        loop {
            let mut line = String::new();
            assert_ne!(stream.read_line(&mut line).await.unwrap(), 0);
            if line == "\r\n" {
                break;
            }
            let (key, value) = line.split_once(':').unwrap();
            if key.eq_ignore_ascii_case("content-length") {
                length = Some(value.trim().parse::<usize>().unwrap());
            }
        }
        let mut data = vec![0; length.unwrap()];
        stream.read_exact(&mut data).await.unwrap();
        log.lock().unwrap().push((id, data));
        stream
            .get_mut()
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
            .await
            .unwrap();
        stream.get_mut().flush().await.unwrap();
    }
}

async fn serve_h2(stream: ServerTls, id: usize, log: Received) {
    let mut server = h2::server::handshake(stream).await.unwrap();
    let mut requests = JoinSet::new();
    while let Some(Ok((request, mut reply))) = server.accept().await {
        assert_eq!(
            request.uri().path().trim_end_matches('/'),
            "/browser-profile"
        );
        let log = Arc::clone(&log);
        requests.spawn(async move {
            let mut body = request.into_body();
            let mut received = Vec::new();
            while let Some(data) = body.data().await {
                let data = data.unwrap();
                body.flow_control().release_capacity(data.len()).unwrap();
                received.extend_from_slice(&data);
            }
            log.lock().unwrap().push((id, received));
            let mut stream = reply.send_response(http::Response::new(()), false).unwrap();
            stream
                .send_data(Bytes::from_static(b"verified-h2"), true)
                .unwrap();
        });
    }
    while let Some(result) = requests.join_next().await {
        result.unwrap();
    }
}

async fn connect(
    endpoint: &RawEndpoint,
    address: SocketAddr,
    alpn: &[u8],
    tfo: bool,
) -> Result<RawIo, VlessRawFailure> {
    let facts = Arc::new(RawSessionFacts::new());
    let io = endpoint.dial
        .connect_resolved(
            &crate::server_resolution::ResolvedServerTarget::single_socket(address, None),
            Instant::now() + WAIT,
            &CancellationToken::new(),
            &facts,
        )
        .await?;
    assert_eq!(io.negotiated_alpn(), Some(alpn));
    assert_eq!(
        facts.snapshot().negotiated_tls_version,
        Some(u16::from(rustls::ProtocolVersion::TLSv1_3))
    );
    assert!(io.effective_tls_session_guard().is_some());
    if cfg!(windows) && tfo {
        assert!(
            io.used_tfo_syn_data(),
            "new TLS socket did not send the ClientHello with TFO"
        );
    }
    Ok(io)
}

#[allow(
    clippy::too_many_lines,
    clippy::large_futures,
    reason = "full TLS pool fixture intentionally owns H1/H2, TFO, rotation, and exact receipt state"
)]
async fn run(version: &str, fingerprint: &str, tfo: bool) {
    let alpn = if version == "h1" {
        b"http/1.1".as_slice()
    } else {
        b"h2"
    };
    let (config, ca) = material(&[alpn]);
    let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let address = listener.local_addr().unwrap();
    let log = Received::default();
    let observed = Arc::clone(&log);
    let server = tokio::spawn(async move {
        let mut peers = JoinSet::new();
        for id in 1..=2 {
            let (wire, _) = listener.accept().await.unwrap();
            let cfg = Arc::clone(&config);
            let log = Arc::clone(&observed);
            peers.spawn(async move {
                let mut stream = RustlsAsyncStream::from_server(
                    wire,
                    rustls::ServerConnection::new(cfg).unwrap(),
                );
                stream.complete_server_handshake().await.unwrap();
                assert_eq!(stream.requested_server_name(), Some(NAME));
                assert_eq!(stream.negotiated_server_alpn(), Some(alpn));
                if alpn == b"h2" {
                    serve_h2(stream, id, log).await;
                } else {
                    serve_h1(stream, id, log).await;
                }
            });
        }
        while let Some(result) = peers.join_next().await {
            result.unwrap();
        }
    });
    let mut ep = endpoint(address, version, fingerprint, &ca, tfo);
    let generation = Arc::new(AtomicU64::new(1));
    let super::physical::Security::Stream(super::StreamSecurity::Tls(tls)) =
        &mut Arc::make_mut(&mut ep.dial).security
    else {
        panic!("expected the TLS dial path");
    };
    Arc::make_mut(tls).session_template.tls_auth_gen = Some(Arc::clone(&generation));
    let tasks = Arc::new(XhttpTcpTasks::new());
    ep.set_xhttp_tcp_registry(&tasks);
    let super::transport::Transport::Xhttp(plan) = &ep.transport else {
        panic!("expected an XHTTP transport");
    };
    let cancel = CancellationToken::new();
    let mut h1_holder = None;
    for (index, body) in [b"first".as_slice(), b"second", b"third"]
        .into_iter()
        .enumerate()
    {
        if index == 2 {
            generation.fetch_add(1, Ordering::AcqRel);
        }
        if version == "h1" {
            let super::xhttp_plan::Upload::Http1(super::xhttp_plan::H1::Packet(client)) = &plan.upload else {
                panic!("expected an HTTP/1 packet plan");
            };
            let slot = client
                .reserve(address, None, true, &tasks)
                .expect("reserve H1 packet slot");
            let post = client
                .prepare_upload(
                    slot,
                    Instant::now() + WAIT,
                    &cancel,
                    connect(&ep, address, alpn, tfo),
                )
                .await
                .unwrap();
            let redial = Redial::new(
                &tasks,
                Arc::new(|_| Box::pin(async { panic!("unexpected redial inside one POST") })),
            );
            let mut io = client
                .open(post, redial, async |_| {
                    Ok(Box::new(tokio::io::empty())
                        as weneed_xhttp::xhttp_client_request::XhttpDownloadStream)
                })
                .await
                .unwrap();
            io.write_all(body).await.unwrap();
            io.shutdown().await.unwrap();
            if index == 0 {
                h1_holder = Some(io);
            }
        } else {
            let super::xhttp_plan::Upload::Http2 { plan: client, .. } = &plan.upload else {
                panic!("expected an HTTP/2 plan");
            };
            let dial = Dial {
                server: address,
                scope: None,
                deadline: Instant::now() + WAIT,
                cancel: &cancel,
            };
            let slot = client
                .pool
                .reserve(
                    &tasks,
                    &dial,
                    SlotKind::Fixed,
                    connect(&ep, address, alpn, tfo),
                )
                .await
                .unwrap();
            let mut io = client
                .open_duplex(slot, dial.deadline, &cancel)
                .await
                .unwrap();
            io.write_all(body).await.unwrap();
            io.shutdown().await.unwrap();
            let mut echo = Vec::new();
            io.read_to_end(&mut echo).await.unwrap();
            assert_eq!(&echo, b"verified-h2");
        }
        assert_eq!(
            ep.dial.platform.report().connects_completed(),
            if index == 2 { 2 } else { 1 }
        );
    }
    drop(h1_holder);
    assert_eq!(ep.dial.counters.handshakes.values(), (0, 0));
    assert_eq!(ep.dial.counters.tls_handshakes.values().0, 0);
    drop(ep);
    assert!(tasks.shutdown(WAIT).await);
    assert_eq!(tasks.snapshot().started, tasks.snapshot().joined);
    server.await.unwrap();
    assert_eq!(
        &*log.lock().unwrap(),
        &[
            (1, b"first".to_vec()),
            (1, b"second".to_vec()),
            (2, b"third".to_vec())
        ]
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[allow(
    clippy::large_futures,
    reason = "test future intentionally includes the complete TLS pool matrix"
)]
async fn native_xhttp_tls_profiles_tfo_and_generation_rotation() {
    for version in ["h1", "h2"] {
        for fp in ["chrome", "firefox", "safari"] {
            tokio::time::timeout(WAIT, run(version, fp, fp == "chrome"))
                .await
                .unwrap_or_else(|_| panic!("{version} {fp} TLS fixture stalled"));
        }
    }
}

#[tokio::test]
async fn explicit_h2_rejects_missing_or_h1_alpn_and_untrusted_tls_before_http() {
    use crate::vless_raw_state::VlessRawFailureKind as Kind;
    use std::net::Ipv4Addr;
    use weneed_routing_core::{Destination, Host, Network};
    for (alpn, trusted) in [
        (None, true),
        (Some(b"http/1.1".as_slice()), true),
        (Some(b"h2"), false),
    ] {
        let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let address = listener.local_addr().unwrap();
        let offered: Vec<_> = alpn.into_iter().collect();
        let (cfg, mut ca) = material(&offered);
        if !trusted {
            ca = material(&offered).1;
        }
        let server = tokio::spawn(async move {
            let (wire, _) = listener.accept().await.unwrap();
            let mut stream =
                RustlsAsyncStream::from_server(wire, rustls::ServerConnection::new(cfg).unwrap());
            let handshake = stream.complete_server_handshake().await;
            let mut app = Vec::new();
            if handshake.is_ok() {
                assert_eq!(stream.negotiated_server_alpn(), alpn);
                let _end = stream.read_to_end(&mut app).await;
            } else {
                assert!(!trusted, "authenticated TLS should reach ALPN validation");
            }
            app
        });
        let mut ep = endpoint(address, "h2", "firefox", &ca, false);
        let tasks = Arc::new(XhttpTcpTasks::new());
        ep.set_xhttp_tcp_registry(&tasks);
        let dest = Destination::new(Network::Tcp, Host::Ip(Ipv4Addr::LOCALHOST.into()), 80);
        let stop = CancellationToken::new();
        stop.cancel();
        let error = ep
            .begin(
                &dest,
                Instant::now() + WAIT,
                &stop,
                Arc::new(RawSessionFacts::new()),
            )
            .await
            .err()
            .unwrap();
        assert_eq!(error.kind, Kind::Cancelled);
        assert_eq!(ep.dial.platform.report().sockets_created(), 0);
        let error = ep
            .begin(
                &dest,
                Instant::now() + WAIT,
                &CancellationToken::new(),
                Arc::new(RawSessionFacts::new()),
            )
            .await
            .err()
            .unwrap();
        if trusted {
            assert_eq!(error.kind, Kind::ProtocolVersion);
        } else {
            assert_eq!(
                error.kind,
                Kind::TlsCertificate,
                "untrusted TLS lost its original error"
            );
        }
        assert_eq!(ep.dial.platform.report().connects_completed(), 1);
        drop(ep);
        assert!(tasks.shutdown(WAIT).await);
        assert_eq!(
            tokio::time::timeout(WAIT, server)
                .await
                .unwrap()
                .unwrap(),
            Vec::<u8>::new()
        );
    }
}

#[tokio::test]
async fn a_silent_xhttp_tls_handshake_ends_on_caller_stop_owner_stop_or_the_original_deadline() {
    use crate::vless_raw_state::VlessRawFailureKind as Kind;
    use std::net::Ipv4Addr;
    use weneed_routing_core::{Destination, Host, Network};
    enum End {
        Caller,
        Owner,
        Deadline,
    }
    let (_, ca) = material(&[b"h2"]);
    for end in [End::Caller, End::Owner, End::Deadline] {
        let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let addr = listener.local_addr().unwrap();
        let mut ep = endpoint(addr, "h2", "safari", &ca, false);
        let tasks = Arc::new(XhttpTcpTasks::new());
        ep.set_xhttp_tcp_registry(&tasks);
        let destination = Destination::new(Network::Tcp, Host::Ip(Ipv4Addr::LOCALHOST.into()), 80);
        let cancel = CancellationToken::new();
        let facts = Arc::new(RawSessionFacts::new());
        let deadline = Instant::now()
            + if matches!(end, End::Deadline) {
                Duration::from_millis(600)
            } else {
                WAIT
            };
        let mut opening = Box::pin(ep.begin(&destination, deadline, &cancel, Arc::clone(&facts)));
        let (mut peer, _) = tokio::select! {
            done=&mut opening=>panic!("TLS returned before accepting the socket: {:?}",done.err()),
            accepted=listener.accept()=>accepted.unwrap(),
        };
        let mut header = [0; 5];
        tokio::select! {
            done=&mut opening=>panic!("TLS returned before the ClientHello: {:?}",done.err()),
            read=peer.read_exact(&mut header)=>read.unwrap(),
        };
        assert_eq!(header[0], 22);
        let mut hello = vec![0; usize::from(u16::from_be_bytes([header[3], header[4]]))];
        peer.read_exact(&mut hello).await.unwrap();
        assert_eq!(hello[0], 1);
        match end {
            End::Caller => cancel.cancel(),
            End::Owner => tasks.stop().cancel(),
            End::Deadline => {}
        }
        let failure = tokio::time::timeout(Duration::from_secs(2), opening)
            .await
            .unwrap()
            .err()
            .unwrap();
        if matches!(end, End::Deadline) {
            assert_eq!(failure.kind, Kind::Deadline);
            assert!(Instant::now() >= deadline);
        } else {
            assert_eq!(failure.kind, Kind::Cancelled);
        }
        let mut tail = Vec::new();
        let read = tokio::time::timeout(Duration::from_secs(1), peer.read_to_end(&mut tail))
            .await
            .expect("peer close read timed out")
            .expect("peer close read failed");
        assert_eq!(read, 0);
        assert_eq!(tail, Vec::<u8>::new());
        assert_eq!(ep.dial.counters.tls_handshakes.values().0, 0);
        assert_eq!(ep.dial.platform.report().sockets_created(), 1);
        drop(ep);
        assert!(tasks.shutdown(WAIT).await);
    }
}
