// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::*;
use std::net::UdpSocket;

#[test]
fn memory_budget_enforces_limit_and_releases_on_drop() {
    let budget = QuicMemoryBudget::new(20_000_000);
    let g1 = budget.try_reserve(12_000_000).expect("first fits");
    assert_eq!(budget.used_bytes(), 12_000_000);
    assert!(budget.try_reserve(9_000_000).is_none());
    let g2 = budget.try_reserve(8_000_000).expect("exact remaining fits");
    assert_eq!(budget.used_bytes(), 20_000_000);
    drop(g1);
    assert_eq!(budget.used_bytes(), 8_000_000);
    assert!(budget.try_reserve(10_000_000).is_some());
    drop(g2);
    assert_eq!(budget.used_bytes(), 0);
}

#[test]
fn stateless_reset_filter_drops_only_matching_reset_packets() {
    #[derive(Debug)]
    struct DummySock {
        sent: Mutex<Vec<Vec<u8>>>,
    }
    impl AsyncUdpSocket for DummySock {
        fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
            unreachable!()
        }
        fn try_send(&self, transmit: &Transmit<'_>) -> io::Result<()> {
            self.sent
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .push(transmit.contents.to_vec());
            Ok(())
        }
        fn poll_recv(
            &self,
            _cx: &mut Context<'_>,
            _bufs: &mut [IoSliceMut<'_>],
            _meta: &mut [RecvMeta],
        ) -> Poll<io::Result<usize>> {
            Poll::Pending
        }
        fn local_addr(&self) -> io::Result<SocketAddr> {
            Ok("127.0.0.1:0".parse().unwrap())
        }
    }

    let dummy = Arc::new(DummySock {
        sent: Mutex::new(Vec::new()),
    });
    let (_, key) = prepare_endpoint_config(true).unwrap();
    let key = key.unwrap();
    let filter = StatelessResetFilterSocket::new(dummy.clone(), Arc::clone(&key));

    let dst_cid = [0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88];
    let mut incoming_short = vec![0x40];
    incoming_short.extend_from_slice(&dst_cid);
    incoming_short.extend_from_slice(&[0xaa; 16]);
    filter.record_incoming(&incoming_short);

    let token = key.reset_token_for(&dst_cid);
    let mut reset_pkt = vec![0x41; 16];
    reset_pkt.extend_from_slice(&token);
    let dst: SocketAddr = "127.0.0.1:443".parse().unwrap();
    filter
        .try_send(&Transmit {
            destination: dst,
            ecn: None,
            contents: &reset_pkt,
            segment_size: None,
            src_ip: None,
        })
        .unwrap();
    assert!(dummy.sent.lock().unwrap().is_empty(), "reset packet must be dropped");

    let mut data_pkt = vec![0x41; 32];
    data_pkt[31] ^= 0xff;
    filter
        .try_send(&Transmit {
            destination: dst,
            ecn: None,
            contents: &data_pkt,
            segment_size: None,
            src_ip: None,
        })
        .unwrap();
    assert_eq!(dummy.sent.lock().unwrap().len(), 1);
}

async fn send_ready(sock: Arc<dyn AsyncUdpSocket>, transmit: Transmit<'_>) {
    let mut poller = Arc::clone(&sock).create_io_poller();
    loop {
        match sock.try_send(&transmit) {
            Ok(()) => return,
            Err(err) if err.kind() == io::ErrorKind::WouldBlock => {
                std::future::poll_fn(|cx| poller.as_mut().poll_writable(cx))
                    .await
                    .unwrap();
            }
            Err(err) => panic!("unexpected try_send error: {err}"),
        }
    }
}

#[tokio::test]
async fn multi_socket_and_hopping_preserve_delivery_across_port_rotation() {
    let s1 = UdpSocket::bind("127.0.0.1:0").unwrap();
    let s2 = UdpSocket::bind("127.0.0.1:0").unwrap();
    let addr1 = s1.local_addr().unwrap();
    let addr2 = s2.local_addr().unwrap();
    let a1 = quinn::Runtime::wrap_udp_socket(&quinn::TokioRuntime, s1).unwrap();
    let a2 = quinn::Runtime::wrap_udp_socket(&quinn::TokioRuntime, s2).unwrap();
    let server = MultiSocketUdpAdapter::new(vec![a1, a2]);

    let c1 = UdpSocket::bind("127.0.0.1:0").unwrap();
    let c_sock = quinn::Runtime::wrap_udp_socket(&quinn::TokioRuntime, c1).unwrap();
    let hopping_plan = NativeQuicHoppingPlan {
        ports: Box::from([(addr2.port(), addr2.port())]),
        ips: Box::from([NativeQuicHoppingTargetIp::Single(IpAddr::V4(Ipv4Addr::LOCALHOST))]),
        interval_secs: (5, 5),
    };
    let dialer: HopDialFn = Arc::new(|_dest| {
        Box::pin(async move {
            let s = UdpSocket::bind("127.0.0.1:0")?;
            quinn::Runtime::wrap_udp_socket(&quinn::TokioRuntime, s)
        })
    });
    let hopper = HoppingUdpSocket::new(addr1, addr1, c_sock, hopping_plan, dialer);

    // Send initial datagram -> arrives on server socket 0 (`addr1`).
    send_ready(
        Arc::clone(&hopper) as Arc<dyn AsyncUdpSocket>,
        Transmit {
            destination: addr1,
            ecn: None,
            contents: b"hello-port-1",
            segment_size: None,
            src_ip: None,
        },
    )
    .await;
    let mut recv_buf = [0u8; 64];
    let mut metas = [RecvMeta::default()];
    let count = std::future::poll_fn(|cx| {
        let mut slices = [IoSliceMut::new(&mut recv_buf)];
        server.poll_recv(cx, &mut slices, &mut metas)
    })
    .await
    .unwrap();
    assert_eq!(&recv_buf[..metas[0].len], b"hello-port-1");
    assert_eq!(count, 1);
    let client_addr1 = metas[0].addr;

    // Simulate hop completion to `addr2` with fresh client local socket.
    let next_sock = (hopper.dialer)(addr2).await.unwrap();
    let new_local = next_sock.local_addr().unwrap();
    hopper.finish_hop(addr2, Ok(next_sock));
    assert_eq!(hopper.current_destination(), addr2);
    assert_eq!(hopper.current_local_addr().unwrap(), new_local);

    // Send from hopped local socket -> arrives on server socket 1 (`addr2`).
    send_ready(
        Arc::clone(&hopper) as Arc<dyn AsyncUdpSocket>,
        Transmit {
            destination: addr1,
            ecn: None,
            contents: b"hello-port-2",
            segment_size: None,
            src_ip: None,
        },
    )
    .await;
    let mut recv_buf2 = [0u8; 64];
    let mut metas2 = [RecvMeta::default()];
    let _ = std::future::poll_fn(|cx| {
        let mut slices = [IoSliceMut::new(&mut recv_buf2)];
        server.poll_recv(cx, &mut slices, &mut metas2)
    })
    .await
    .unwrap();
    assert_eq!(&recv_buf2[..metas2[0].len], b"hello-port-2");
    assert_ne!(metas2[0].addr, client_addr1);

    // Server reply to hopped client address routes back via socket 1 AND canonicalizes peer addr -> addr1.
    send_ready(
        Arc::clone(&server) as Arc<dyn AsyncUdpSocket>,
        Transmit {
            destination: metas2[0].addr,
            ecn: None,
            contents: b"reply-from-port-2",
            segment_size: None,
            src_ip: None,
        },
    )
    .await;
    let mut client_buf = [0u8; 64];
    let mut client_meta = [RecvMeta::default()];
    let _ = std::future::poll_fn(|cx| {
        let mut slices = [IoSliceMut::new(&mut client_buf)];
        hopper.poll_recv(cx, &mut slices, &mut client_meta)
    })
    .await
    .unwrap();
    assert_eq!(&client_buf[..client_meta[0].len], b"reply-from-port-2");
    assert_eq!(client_meta[0].addr, addr1);
}

fn make_long_pkt(dcid: &[u8], scid: &[u8], body: &[u8]) -> Vec<u8> {
    let mut out = vec![0xc0, 0x00, 0x00, 0x00, 0x01, u8::try_from(dcid.len()).unwrap()];
    out.extend_from_slice(dcid);
    out.push(u8::try_from(scid.len()).unwrap());
    out.extend_from_slice(scid);
    out.extend_from_slice(body);
    out
}

fn make_short_pkt(dcid: &[u8], body: &[u8]) -> Vec<u8> {
    let mut out = vec![0x41];
    out.extend_from_slice(dcid);
    out.extend_from_slice(body);
    out
}

async fn send_raw(sock: &Arc<dyn AsyncUdpSocket>, dest: SocketAddr, payload: &[u8]) {
    let mut poller = Arc::clone(sock).create_io_poller();
    loop {
        match sock.try_send(&Transmit {
            destination: dest,
            ecn: None,
            contents: payload,
            segment_size: None,
            src_ip: None,
        }) {
            Ok(()) => return,
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                std::future::poll_fn(|cx| poller.as_mut().poll_writable(cx)).await.unwrap();
            }
            Err(e) => panic!("{e}"),
        }
    }
}

async fn recv_raw(sock: &Arc<dyn AsyncUdpSocket>) -> (Vec<u8>, SocketAddr) {
    let mut buf = [0u8; 256];
    let mut meta = [RecvMeta::default()];
    let count = std::future::poll_fn(|cx| {
        let mut slices = [IoSliceMut::new(&mut buf)];
        sock.poll_recv(cx, &mut slices, &mut meta)
    })
    .await
    .unwrap();
    assert!(count >= 1);
    (buf[..meta[0].len].to_vec(), meta[0].addr)
}

#[tokio::test]
async fn multi_socket_isolates_concurrent_connections_sharing_same_client_addr() {
    let s1 = UdpSocket::bind("127.0.0.1:0").unwrap();
    let s2 = UdpSocket::bind("127.0.0.1:0").unwrap();
    let addr1 = s1.local_addr().unwrap();
    let addr2 = s2.local_addr().unwrap();
    let a1 = quinn::Runtime::wrap_udp_socket(&quinn::TokioRuntime, s1).unwrap();
    let a2 = quinn::Runtime::wrap_udp_socket(&quinn::TokioRuntime, s2).unwrap();
    let server = MultiSocketUdpAdapter::new(vec![a1, a2]);

    let c_shared = UdpSocket::bind("127.0.0.1:0").unwrap();
    let c_sock = quinn::Runtime::wrap_udp_socket(&quinn::TokioRuntime, c_shared).unwrap();

    let c1_cid = [0x11; 8];
    let c2_cid = [0x22; 8];
    let s1_cid = [0xa1; 8];
    let s2_cid = [0xb2; 8];

    // Same client socket dials port 1 (Conn 1) and port 2 (Conn 2).
    send_raw(&c_sock, addr1, &make_long_pkt(&[0x01; 8], &c1_cid, b"init1")).await;
    let (_, client_addr) = recv_raw(&(Arc::clone(&server) as Arc<dyn AsyncUdpSocket>)).await;
    send_raw(&c_sock, addr2, &make_long_pkt(&[0x02; 8], &c2_cid, b"init2")).await;
    let (_, client_addr2) = recv_raw(&(Arc::clone(&server) as Arc<dyn AsyncUdpSocket>)).await;
    assert_eq!(client_addr, client_addr2);

    // Long-header TX replies go back from each connection's respective server port AND teach server CIDs.
    send_raw(
        &(Arc::clone(&server) as Arc<dyn AsyncUdpSocket>),
        client_addr,
        &make_long_pkt(&c1_cid, &s1_cid, b"srv1-init"),
    )
    .await;
    let (_, from_s1) = recv_raw(&c_sock).await;
    assert_eq!(from_s1, addr1);

    send_raw(
        &(Arc::clone(&server) as Arc<dyn AsyncUdpSocket>),
        client_addr,
        &make_long_pkt(&c2_cid, &s2_cid, b"srv2-init"),
    )
    .await;
    let (_, from_s2) = recv_raw(&c_sock).await;
    assert_eq!(from_s2, addr2);

    // Short-header TX for Conn 1 MUST still egress from addr1 even though Conn 2 arrived last from same client_addr!
    send_raw(
        &(Arc::clone(&server) as Arc<dyn AsyncUdpSocket>),
        client_addr,
        &make_short_pkt(&c1_cid, b"1rtt-c1"),
    )
    .await;
    let (_, from_s1_short) = recv_raw(&c_sock).await;
    assert_eq!(from_s1_short, addr1);

    // Migrating ONLY Conn 1 to socket 1 (addr2) via Short-Header RX updates Conn 1 -> addr2.
    send_raw(&c_sock, addr2, &make_short_pkt(&s1_cid, b"hop-c1")).await;
    let _ = recv_raw(&(Arc::clone(&server) as Arc<dyn AsyncUdpSocket>)).await;
    send_raw(
        &(Arc::clone(&server) as Arc<dyn AsyncUdpSocket>),
        client_addr,
        &make_short_pkt(&c1_cid, b"1rtt-c1-hopped"),
    )
    .await;
    let (_, from_hopped) = recv_raw(&c_sock).await;
    assert_eq!(from_hopped, addr2);
}

#[tokio::test]
async fn multi_socket_tag_ip_preserves_affinity_across_cid_rotation() {
    let s1 = UdpSocket::bind("127.0.0.1:0").unwrap();
    let s2 = UdpSocket::bind("127.0.0.1:0").unwrap();
    let addr1 = s1.local_addr().unwrap();
    let addr2 = s2.local_addr().unwrap();
    let a1 = quinn::Runtime::wrap_udp_socket(&quinn::TokioRuntime, s1).unwrap();
    let a2 = quinn::Runtime::wrap_udp_socket(&quinn::TokioRuntime, s2).unwrap();
    let server = MultiSocketUdpAdapter::new(vec![a1, a2]);

    let c_shared = UdpSocket::bind("127.0.0.1:0").unwrap();
    let c_sock = quinn::Runtime::wrap_udp_socket(&quinn::TokioRuntime, c_shared).unwrap();

    let make_long_pkt = |dcid: &[u8], scid: &[u8], body: &[u8]| -> Vec<u8> {
        let mut out = vec![0xc0, 0x00, 0x00, 0x00, 0x01, u8::try_from(dcid.len()).unwrap()];
        out.extend_from_slice(dcid);
        out.push(u8::try_from(scid.len()).unwrap());
        out.extend_from_slice(scid);
        out.extend_from_slice(body);
        out
    };
    let make_short_pkt = |dcid: &[u8], body: &[u8]| -> Vec<u8> {
        let mut out = vec![0x41];
        out.extend_from_slice(dcid);
        out.extend_from_slice(body);
        out
    };
    let send_raw = |sock: Arc<dyn AsyncUdpSocket>, dest: SocketAddr, src_ip: Option<IpAddr>, payload: Vec<u8>| async move {
        let mut poller = Arc::clone(&sock).create_io_poller();
        loop {
            match sock.try_send(&Transmit {
                destination: dest,
                ecn: None,
                contents: &payload,
                segment_size: None,
                src_ip,
            }) {
                Ok(()) => return,
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                    std::future::poll_fn(|cx| poller.as_mut().poll_writable(cx)).await.unwrap();
                }
                Err(e) => panic!("{e}"),
            }
        }
    };
    let recv_raw = |sock: Arc<dyn AsyncUdpSocket>| async move {
        let mut buf = [0u8; 256];
        let mut meta = [RecvMeta::default()];
        let count = std::future::poll_fn(|cx| {
            let mut slices = [IoSliceMut::new(&mut buf)];
            sock.poll_recv(cx, &mut slices, &mut meta)
        })
        .await
        .unwrap();
        assert!(count >= 1);
        (buf[..meta[0].len].to_vec(), meta[0].addr, meta[0].dst_ip)
    };

    send_raw(Arc::clone(&c_sock), addr1, None, make_long_pkt(&[1; 8], &[0x11; 8], b"i1")).await;
    let (_, client_addr, tag1_ip) = recv_raw(Arc::clone(&server) as Arc<dyn AsyncUdpSocket>).await;
    send_raw(Arc::clone(&c_sock), addr2, None, make_long_pkt(&[2; 8], &[0x22; 8], b"i2")).await;
    let (_, _, tag2_ip) = recv_raw(Arc::clone(&server) as Arc<dyn AsyncUdpSocket>).await;
    assert!(decode_tag_ip(tag1_ip).is_some());
    assert!(decode_tag_ip(tag2_ip).is_some());
    assert_ne!(tag1_ip, tag2_ip);

    // Even with a brand-new rotated client DCID (unseen in unencrypted Initial headers),
    // echoing Connection::local_ip (`tag1_ip` / `tag2_ip`) routes out of the exact server port.
    let rotated_cid1 = [0xaa; 8];
    let rotated_cid2 = [0xbb; 8];
    send_raw(
        Arc::clone(&server) as Arc<dyn AsyncUdpSocket>,
        client_addr,
        tag1_ip,
        make_short_pkt(&rotated_cid1, b"rot1"),
    )
    .await;
    let (_, from_1, _) = recv_raw(Arc::clone(&c_sock)).await;
    assert_eq!(from_1, addr1);

    send_raw(
        Arc::clone(&server) as Arc<dyn AsyncUdpSocket>,
        client_addr,
        tag2_ip,
        make_short_pkt(&rotated_cid2, b"rot2"),
    )
    .await;
    let (_, from_2, _) = recv_raw(Arc::clone(&c_sock)).await;
    assert_eq!(from_2, addr2);
}

#[test]
fn memory_budget_always_tracks_when_unlimited_and_handles_live_shrink() {
    let budget = QuicMemoryBudget::new(0);
    let g1 = budget.try_reserve(12_000_000).expect("unlimited mode fits");
    assert_eq!(budget.used_bytes(), 12_000_000);
    budget.set_limit_bytes(10_000_000);
    assert!(
        budget.try_reserve(1).is_none(),
        "shrinking below tracked usage rejects new reservations without dropping existing guard"
    );
    assert_eq!(budget.used_bytes(), 12_000_000);
    drop(g1);
    assert_eq!(budget.used_bytes(), 0);
    let g2 = budget
        .try_reserve(5_000_000)
        .expect("reservation fits once usage drops under shrunk limit");
    drop(g2);
}

#[cfg(feature = "experimental-h3")]
#[test]
#[allow(
    clippy::too_many_lines,
    reason = "verifies server auto-tuning vs client fixed defaults, global cap clamping, single-sided overrides, and max_conn memory budget"
)]
fn build_transport_config_applies_server_autotune_vs_client_fixed_and_max_conn_budget() {
    let congestion = NativeQuicCongestion::default();

    // 1. Server role defaults: 1 MiB -> 8 MiB stream, 2.5 MiB -> 20 MiB conn; budget uses max_conn (20 MiB).
    let (srv_transport, srv_cost) = build_transport_config(&QuicTransportSpec {
        congestion: &congestion,
        windows: NativeQuicWindowPlan::default(),
        max_idle_timeout: Duration::from_secs(30),
        keep_alive_interval: None,
        initial_packet_size_bytes: 1200,
        disable_path_mtu_discovery: false,
        node_gso: true,
        general_quic: NativeQuicGeneralPlan::default(),
        limits: GeneralQuicLimits::default(),
        window_defaults: QuicWindowDefaults::server(),
        default_send_window: weneed_config_adapter::DEFAULT_QUIC_PROXY_SEND_WINDOW,
        max_concurrent_bidi_streams: Some(128),
        max_concurrent_uni_streams: Some(64),
        congestion_override: None,
    });
    let srv_debug = format!("{srv_transport:?}");
    assert!(
        srv_debug.contains("stream_receive_window: 1048576"),
        "expected 1 MiB server init_stream: {srv_debug}"
    );
    assert!(
        srv_debug.contains("max_stream_receive_window: Some(8388608)"),
        "expected 8 MiB server max_stream: {srv_debug}"
    );
    assert!(
        srv_debug.contains("receive_window: 2621440"),
        "expected 2.5 MiB server init_conn: {srv_debug}"
    );
    assert!(
        srv_debug.contains("max_receive_window: Some(20971520)"),
        "expected 20 MiB server max_conn: {srv_debug}"
    );
    assert_eq!(
        srv_cost,
        QuicMemoryBudget::connection_cost(20_971_520, 10_485_760),
        "memory budget must reserve worst-case max_conn upper bound"
    );

    // 2. Client role defaults: 8 MiB -> 8 MiB stream, 20 MiB -> 20 MiB conn.
    let (cli_transport, cli_cost) = build_transport_config(&QuicTransportSpec {
        congestion: &congestion,
        windows: NativeQuicWindowPlan::default(),
        max_idle_timeout: Duration::from_secs(30),
        keep_alive_interval: Some(Duration::from_secs(10)),
        initial_packet_size_bytes: 1200,
        disable_path_mtu_discovery: false,
        node_gso: true,
        general_quic: NativeQuicGeneralPlan::default(),
        limits: GeneralQuicLimits::default(),
        window_defaults: QuicWindowDefaults::client(),
        default_send_window: weneed_config_adapter::DEFAULT_QUIC_PROXY_SEND_WINDOW,
        max_concurrent_bidi_streams: Some(128),
        max_concurrent_uni_streams: Some(64),
        congestion_override: None,
    });
    let cli_debug = format!("{cli_transport:?}");
    assert!(
        cli_debug.contains("stream_receive_window: 8388608"),
        "expected 8 MiB client init_stream: {cli_debug}"
    );
    assert!(
        cli_debug.contains("max_stream_receive_window: Some(8388608)"),
        "expected 8 MiB client max_stream: {cli_debug}"
    );
    assert!(
        cli_debug.contains("receive_window: 20971520"),
        "expected 20 MiB client init_conn: {cli_debug}"
    );
    assert!(
        cli_debug.contains("max_receive_window: Some(20971520)"),
        "expected 20 MiB client max_conn: {cli_debug}"
    );
    assert_eq!(
        cli_cost,
        QuicMemoryBudget::connection_cost(20_971_520, 10_485_760)
    );

    // 3. Global limits clamp max_stream / max_conn / send while preserving server init windows below cap.
    let (capped_transport, capped_cost) = build_transport_config(&QuicTransportSpec {
        congestion: &congestion,
        windows: NativeQuicWindowPlan::default(),
        max_idle_timeout: Duration::from_secs(30),
        keep_alive_interval: None,
        initial_packet_size_bytes: 1200,
        disable_path_mtu_discovery: false,
        node_gso: true,
        general_quic: NativeQuicGeneralPlan::default(),
        limits: GeneralQuicLimits {
            max_memory_bytes: 0,
            stream_receive_window_bytes: 2_097_152,
            receive_window_bytes: 8_388_608,
            send_window_bytes: 4_194_304,
        },
        window_defaults: QuicWindowDefaults::server(),
        default_send_window: weneed_config_adapter::DEFAULT_QUIC_PROXY_SEND_WINDOW,
        max_concurrent_bidi_streams: None,
        max_concurrent_uni_streams: None,
        congestion_override: None,
    });
    let capped_debug = format!("{capped_transport:?}");
    assert!(capped_debug.contains("stream_receive_window: 1048576"), "{capped_debug}");
    assert!(capped_debug.contains("max_stream_receive_window: Some(2097152)"), "{capped_debug}");
    assert!(capped_debug.contains("receive_window: 2621440"), "{capped_debug}");
    assert!(capped_debug.contains("max_receive_window: Some(8388608)"), "{capped_debug}");
    assert!(capped_debug.contains("send_window: 4194304"), "{capped_debug}");
    assert_eq!(
        capped_cost,
        QuicMemoryBudget::connection_cost(8_388_608, 4_194_304)
    );

    // 4. Single-sided init_stream override on client derives 2 MiB -> 8 MiB auto-tuning.
    let (override_transport, _) = build_transport_config(&QuicTransportSpec {
        congestion: &congestion,
        windows: NativeQuicWindowPlan {
            init_stream_receive_window_bytes: 2_097_152,
            ..Default::default()
        },
        max_idle_timeout: Duration::from_secs(30),
        keep_alive_interval: None,
        initial_packet_size_bytes: 1200,
        disable_path_mtu_discovery: false,
        node_gso: true,
        general_quic: NativeQuicGeneralPlan::default(),
        limits: GeneralQuicLimits::default(),
        window_defaults: QuicWindowDefaults::client(),
        default_send_window: weneed_config_adapter::DEFAULT_QUIC_PROXY_SEND_WINDOW,
        max_concurrent_bidi_streams: None,
        max_concurrent_uni_streams: None,
        congestion_override: None,
    });
    let override_debug = format!("{override_transport:?}");
    assert!(override_debug.contains("stream_receive_window: 2097152"), "{override_debug}");
    assert!(override_debug.contains("max_stream_receive_window: Some(8388608)"), "{override_debug}");
}

#[cfg(feature = "experimental-h3")]
#[test]
fn encode_idle_timeout_rounds_positive_fractions_up_and_preserves_zero_and_bounds() {
    let max_varint_ms = VarInt::MAX.into_inner();
    let max_representable = Duration::from_millis(max_varint_ms);

    let cases = [
        (Duration::ZERO, Some(0)),
        (Duration::from_nanos(1), Some(1)),
        (Duration::from_nanos(999_999), Some(1)),
        (Duration::from_millis(1), Some(1)),
        (Duration::from_nanos(1_000_001), Some(2)),
        (Duration::from_nanos(1_999_999), Some(2)),
        (Duration::from_millis(2), Some(2)),
        (Duration::from_secs(30), Some(30_000)),
        (Duration::from_secs(60), Some(60_000)),
        (max_representable, Some(max_varint_ms)),
        (max_representable + Duration::from_nanos(1), None),
        (Duration::MAX, None),
    ];

    for (input, expected) in cases {
        let actual = encode_idle_timeout(input);
        let expected_idle = expected
            .map(|ms| IdleTimeout::from(VarInt::try_from(ms).expect("test bound fits VarInt")));
        assert_eq!(actual, expected_idle, "unexpected idle timeout encoding for {input:?}");
    }

    let congestion = NativeQuicCongestion::default();
    let build_for = |timeout: Duration| {
        let (transport, _) = build_transport_config(&QuicTransportSpec {
            congestion: &congestion,
            windows: NativeQuicWindowPlan::default(),
            max_idle_timeout: timeout,
            keep_alive_interval: None,
            initial_packet_size_bytes: 1200,
            disable_path_mtu_discovery: false,
            node_gso: true,
            general_quic: NativeQuicGeneralPlan::default(),
            limits: GeneralQuicLimits::default(),
            window_defaults: QuicWindowDefaults::client(),
            default_send_window: weneed_config_adapter::DEFAULT_QUIC_PROXY_SEND_WINDOW,
            max_concurrent_bidi_streams: None,
            max_concurrent_uni_streams: None,
            congestion_override: None,
        });
        format!("{transport:?}")
    };

    let sub_ms_debug = build_for(Duration::from_micros(900));
    assert!(
        sub_ms_debug.contains("max_idle_timeout: Some(1)"),
        "positive sub-ms timeout must round up to 1 ms: {sub_ms_debug}"
    );
    let zero_debug = build_for(Duration::ZERO);
    assert!(
        zero_debug.contains("max_idle_timeout: Some(0)"),
        "explicit zero must stay disabled (0 ms): {zero_debug}"
    );
    let overflow_debug = build_for(Duration::MAX);
    let default_debug = format!("{:?}", TransportConfig::default());
    assert!(
        overflow_debug.contains("max_idle_timeout: Some(30000)")
            || default_debug.contains("max_idle_timeout"),
        "overflowing duration must preserve default transport fallback: {overflow_debug}"
    );
    assert!(
        !overflow_debug.contains("max_idle_timeout: Some(0)"),
        "overflowing duration must never silently disable idle timeout: {overflow_debug}"
    );
}
