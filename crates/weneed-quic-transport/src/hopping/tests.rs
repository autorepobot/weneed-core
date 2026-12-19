// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::*;
use crate::MultiSocketUdpAdapter;
use crate::runtime::{Counters, Tasks};
use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::signature::{Ed25519KeyPair, KeyPair};
use quinn::rustls::RootCertStore;
use quinn::rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use std::net::UdpSocket;
use std::sync::atomic::AtomicUsize;

#[derive(Debug)]
struct TrackedUdpSocket {
    inner: Arc<dyn AsyncUdpSocket>,
    closed_counter: Arc<AtomicUsize>,
}

impl TrackedUdpSocket {
    fn wrap(
        inner: Arc<dyn AsyncUdpSocket>,
        opened_counter: &AtomicUsize,
        closed_counter: &Arc<AtomicUsize>,
    ) -> Arc<dyn AsyncUdpSocket> {
        opened_counter.fetch_add(1, Ordering::AcqRel);
        Arc::new(Self {
            inner,
            closed_counter: Arc::clone(closed_counter),
        })
    }
}

impl Drop for TrackedUdpSocket {
    fn drop(&mut self) {
        self.closed_counter.fetch_add(1, Ordering::AcqRel);
    }
}

impl AsyncUdpSocket for TrackedUdpSocket {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        Arc::clone(&self.inner).create_io_poller()
    }

    fn try_send(&self, transmit: &Transmit<'_>) -> io::Result<()> {
        self.inner.try_send(transmit)
    }

    fn poll_recv(
        &self,
        cx: &mut Context<'_>,
        buffers: &mut [IoSliceMut<'_>],
        meta: &mut [RecvMeta],
    ) -> Poll<io::Result<usize>> {
        self.inner.poll_recv(cx, buffers, meta)
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.inner.local_addr()
    }

    fn max_transmit_segments(&self) -> usize {
        self.inner.max_transmit_segments()
    }

    fn max_receive_segments(&self) -> usize {
        self.inner.max_receive_segments()
    }

    fn may_fragment(&self) -> bool {
        self.inner.may_fragment()
    }
}

async fn send_ready(sock: Arc<dyn AsyncUdpSocket>, transmit: Transmit<'_>) {
    let mut poller = Arc::clone(&sock).create_io_poller();
    loop {
        match sock.try_send(&transmit) {
            Ok(()) => return,
            Err(err) if err.kind() == io::ErrorKind::WouldBlock => {
                std::future::poll_fn(|cx| poller.as_mut().poll_writable(cx))
                    .await
                    .expect("poller writable");
            }
            Err(err) => panic!("unexpected try_send error: {err}"),
        }
    }
}

fn der_wrap(tag: u8, body: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(4 + body.len());
    out.push(tag);
    if body.len() < 128 {
        out.push(u8::try_from(body.len()).expect("len < 128"));
    } else {
        let len_u16 = u16::try_from(body.len()).expect("len < 65536");
        let be = len_u16.to_be_bytes();
        if be[0] == 0 {
            out.extend_from_slice(&[0x81, be[1]]);
        } else {
            out.extend_from_slice(&[0x82, be[0], be[1]]);
        }
    }
    out.extend_from_slice(body);
    out
}

fn generate_ephemeral_localhost_ed25519_cert()
-> (CertificateDer<'static>, PrivateKeyDer<'static>) {
    let rng = SystemRandom::new();
    let pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng).expect("generate Ed25519 PKCS#8");
    let key_pair = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).expect("parse Ed25519 PKCS#8");
    let pub_key = key_pair.public_key().as_ref();

    // Ed25519 AlgorithmIdentifier: SEQUENCE { OID 1.3.101.112 }
    let alg_id = der_wrap(0x30, &[0x06, 0x03, 0x2b, 0x65, 0x70]);

    let version = der_wrap(0xa0, &[0x02, 0x01, 0x02]);
    let serial = der_wrap(0x02, &[0x01]);

    // Name: CN=localhost
    let cn_atv = {
        let mut inner = vec![0x06, 0x03, 0x55, 0x04, 0x03];
        inner.extend_from_slice(&der_wrap(0x0c, b"localhost"));
        der_wrap(0x30, &inner)
    };
    let name = der_wrap(0x30, &der_wrap(0x31, &cn_atv));

    // Validity: 2020-01-01 .. 2099-12-31
    let mut validity_inner = der_wrap(0x17, b"200101000000Z");
    validity_inner.extend_from_slice(&der_wrap(0x18, b"20991231235959Z"));
    let validity = der_wrap(0x30, &validity_inner);

    // SubjectPublicKeyInfo
    let mut spki_bits = Vec::with_capacity(1 + pub_key.len());
    spki_bits.push(0x00);
    spki_bits.extend_from_slice(pub_key);
    let mut spki_inner = alg_id.clone();
    spki_inner.extend_from_slice(&der_wrap(0x03, &spki_bits));
    let spki = der_wrap(0x30, &spki_inner);

    // Extensions: subjectAltName (2.5.29.17) = DNS:localhost
    let san_gn = der_wrap(0x30, &der_wrap(0x82, b"localhost"));
    let mut san_ext_inner = vec![0x06, 0x03, 0x55, 0x1d, 17];
    san_ext_inner.extend_from_slice(&der_wrap(0x04, &san_gn));
    let extensions = der_wrap(0xa3, &der_wrap(0x30, &der_wrap(0x30, &san_ext_inner)));

    let mut tbs_inner = Vec::new();
    for field in [&version, &serial, &alg_id, &name, &validity, &name, &spki, &extensions] {
        tbs_inner.extend_from_slice(field);
    }
    let tbs = der_wrap(0x30, &tbs_inner);
    let signature = key_pair.sign(&tbs);

    let mut sig_bits = Vec::with_capacity(1 + signature.as_ref().len());
    sig_bits.push(0x00);
    sig_bits.extend_from_slice(signature.as_ref());

    let mut cert_inner = tbs;
    cert_inner.extend_from_slice(&alg_id);
    cert_inner.extend_from_slice(&der_wrap(0x03, &sig_bits));
    let cert_der = CertificateDer::from(der_wrap(0x30, &cert_inner));
    let key_der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(pkcs8.as_ref().to_vec()));
    (cert_der, key_der)
}

#[tokio::test]
async fn multi_socket_and_hopping_preserve_delivery_across_port_rotation() {
    let s1 = UdpSocket::bind("127.0.0.1:0").expect("bind s1");
    let s2 = UdpSocket::bind("127.0.0.1:0").expect("bind s2");
    let addr1 = s1.local_addr().expect("addr1");
    let addr2 = s2.local_addr().expect("addr2");
    let a1 = quinn::Runtime::wrap_udp_socket(&quinn::TokioRuntime, s1).expect("wrap s1");
    let a2 = quinn::Runtime::wrap_udp_socket(&quinn::TokioRuntime, s2).expect("wrap s2");
    let server = MultiSocketUdpAdapter::new(vec![a1, a2]);

    let c1 = UdpSocket::bind("127.0.0.1:0").expect("bind c1");
    let c_sock = quinn::Runtime::wrap_udp_socket(&quinn::TokioRuntime, c1).expect("wrap c1");
    let hopping_plan = NativeQuicHoppingPlan {
        ports: Box::from([(addr2.port(), addr2.port())]),
        ips: Box::from([NativeQuicHoppingTargetIp::Single(IpAddr::V4(
            Ipv4Addr::LOCALHOST,
        ))]),
        interval_secs: (5, 5),
    };
    let dialer: HopDialFn = Arc::new(|_dest| {
        Box::pin(async move {
            let s = UdpSocket::bind("127.0.0.1:0")?;
            quinn::Runtime::wrap_udp_socket(&quinn::TokioRuntime, s)
        })
    });
    let hopper = HoppingUdpSocket::new(addr1, addr1, c_sock, hopping_plan, dialer);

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
    .expect("recv port 1");
    assert_eq!(&recv_buf[..metas[0].len], b"hello-port-1");
    assert_eq!(count, 1);
    let client_addr1 = metas[0].addr;

    let next_sock = (hopper.dialer)(addr2).await.expect("dial port 2");
    let new_local = next_sock.local_addr().expect("new local addr");
    hopper.finish_hop(addr2, Ok(next_sock));
    assert_eq!(hopper.current_destination(), addr2);
    assert_eq!(hopper.current_local_addr().expect("local"), new_local);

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
    .expect("recv port 2");
    assert_eq!(&recv_buf2[..metas2[0].len], b"hello-port-2");
    assert_ne!(metas2[0].addr, client_addr1);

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
    .expect("client recv");
    assert_eq!(&client_buf[..client_meta[0].len], b"reply-from-port-2");
    assert_eq!(client_meta[0].addr, addr1);
}

#[tokio::test]
async fn start_endpoint_hopping_rotates_cids_proactively_validates_guarded_path_and_stops_cleanly() {
    let (cert_der, key_der) = generate_ephemeral_localhost_ed25519_cert();

    let mut transport = quinn::TransportConfig::default();
    transport.datagram_receive_buffer_size(Some(65_536));
    transport.datagram_send_buffer_size(65_536);
    let transport = Arc::new(transport);

    let mut server_cfg =
        quinn::ServerConfig::with_single_cert(vec![cert_der.clone()], key_der).expect("server cfg");
    server_cfg.transport_config(Arc::clone(&transport));
    server_cfg.validate_migrated_peer_address(true);

    let mut roots = RootCertStore::empty();
    roots.add(cert_der).expect("add root cert");
    let mut client_cfg =
        quinn::ClientConfig::with_root_certificates(Arc::new(roots)).expect("client cfg");
    client_cfg.transport_config(Arc::clone(&transport));

    let s1 = UdpSocket::bind("127.0.0.1:0").expect("bind s1");
    let s2 = UdpSocket::bind("127.0.0.1:0").expect("bind s2");
    let addr1 = s1.local_addr().expect("addr1");
    let addr2 = s2.local_addr().expect("addr2");
    let a1 = quinn::Runtime::wrap_udp_socket(&quinn::TokioRuntime, s1).expect("wrap s1");
    let a2 = quinn::Runtime::wrap_udp_socket(&quinn::TokioRuntime, s2).expect("wrap s2");
    let server_adapter = MultiSocketUdpAdapter::new(vec![a1, a2]);

    let server_endpoint = quinn::Endpoint::new_with_abstract_socket(
        quinn::EndpointConfig::default(),
        Some(server_cfg),
        server_adapter,
        Arc::new(quinn::TokioRuntime),
    )
    .expect("server endpoint");

    let server_task = tokio::spawn(async move {
        let incoming = server_endpoint.accept().await.expect("incoming conn");
        let conn = incoming.await.expect("server handshake");
        let dgram_conn = conn.clone();
        let dgram_echo = tokio::spawn(async move {
            while let Ok(payload) = dgram_conn.read_datagram().await {
                if dgram_conn.send_datagram(payload).is_err() {
                    break;
                }
            }
        });
        while let Ok((mut send, mut recv)) = conn.accept_bi().await {
            let data = recv.read_to_end(1024).await.expect("server read_to_end");
            send.write_all(&data).await.expect("server write_all");
            send.finish().expect("server finish");
        }
        dgram_echo.abort();
    });

    let sockets_opened = Arc::new(AtomicUsize::new(0));
    let sockets_closed = Arc::new(AtomicUsize::new(0));
    let dial_attempts = Arc::new(AtomicUsize::new(0));
    let c_init = UdpSocket::bind("127.0.0.1:0").expect("bind c_init");
    let c_init_raw =
        quinn::Runtime::wrap_udp_socket(&quinn::TokioRuntime, c_init).expect("wrap c_init");
    let c_init_sock = TrackedUdpSocket::wrap(c_init_raw, &sockets_opened, &sockets_closed);

    let hopping_plan = NativeQuicHoppingPlan {
        ports: Box::from([(addr1.port(), addr1.port()), (addr2.port(), addr2.port())]),
        ips: Box::from([NativeQuicHoppingTargetIp::Single(IpAddr::V4(
            Ipv4Addr::LOCALHOST,
        ))]),
        interval_secs: (1, 1),
    };

    let opened_counter = Arc::clone(&sockets_opened);
    let closed_counter = Arc::clone(&sockets_closed);
    let attempt_counter = Arc::clone(&dial_attempts);
    let dialer: HopDialFn = Arc::new(move |_dest| {
        let opened = Arc::clone(&opened_counter);
        let closed = Arc::clone(&closed_counter);
        let attempts = Arc::clone(&attempt_counter);
        Box::pin(async move {
            let attempt = attempts.fetch_add(1, Ordering::AcqRel);
            // Inject one transient dial failure on the first hop attempt to verify
            // resilient recovery without killing the active QUIC connection.
            if attempt == 0 {
                return Err(io::Error::other("simulated transient hop dial failure"));
            }
            let s = UdpSocket::bind("127.0.0.1:0")?;
            let wrapped = quinn::Runtime::wrap_udp_socket(&quinn::TokioRuntime, s)?;
            Ok(TrackedUdpSocket::wrap(wrapped, &opened, &closed))
        })
    });

    let (endpoint_socket, hopper) =
        HoppingController::bind_initial(addr1, addr1, c_init_sock, hopping_plan, dialer);
    let client_endpoint = quinn::Endpoint::new_with_abstract_socket(
        quinn::EndpointConfig::default(),
        None,
        endpoint_socket,
        Arc::new(quinn::TokioRuntime),
    )
    .expect("client endpoint");

    let client_conn = client_endpoint
        .connect_with(client_cfg, addr1, "localhost")
        .expect("connect_with")
        .await
        .expect("client handshake");

    let counters = Arc::new(Counters::default());
    let aux = Arc::new(Tasks::new(Arc::clone(&counters)));
    hopper.start_endpoint_hopping(&client_endpoint, &aux);
    // Duplicate attachment call is an idempotent no-op.
    hopper.start_endpoint_hopping(&client_endpoint, &aux);

    // Wait for 1 failed attempt + >= 2 successful proactive hops (>= 3 total physical sockets)
    // WITHOUT sending user traffic, proving the proactive timer + rebind_abstract runs on its own!
    let wait_deadline = Instant::now() + Duration::from_secs(12);
    loop {
        let opened = sockets_opened.load(Ordering::Acquire);
        let stats = client_conn.stats();
        if opened >= 3 && stats.frame_tx.retire_connection_id >= 2 && stats.frame_tx.ping >= 2 {
            break;
        }
        assert!(
            Instant::now() < wait_deadline,
            "timed out waiting for proactive hops: opened={opened}, retire_cid={}, ping={}",
            stats.frame_tx.retire_connection_id,
            stats.frame_tx.ping
        );
        tokio::time::sleep(Duration::from_millis(25)).await;
    }

    // First confirm reliable bidirectional stream round-trip on the migrated path
    // (state-driven confirmation that GuardedPath PATH_CHALLENGE/PATH_RESPONSE completed,
    // without any fixed sleep guess), then stop further timer hops and verify 8/8
    // sequenced post-hop datagrams deliver with zero loss on the rotated socket.
    {
        let (mut send, mut recv) = client_conn
            .open_bi()
            .await
            .expect("open post-hop bidi stream");
        send.write_all(b"post-hop-stream-ok")
            .await
            .expect("write post-hop stream");
        send.finish().expect("finish post-hop stream");
        let echoed_stream = tokio::time::timeout(Duration::from_secs(3), recv.read_to_end(1024))
            .await
            .expect("post-hop stream echo timeout")
            .expect("read post-hop stream echo");
        assert_eq!(echoed_stream, b"post-hop-stream-ok");
    }

    hopper.mark_closed();
    aux.stop_auxiliary().await;
    let task_snap = counters.snapshot();
    assert_eq!(task_snap.tasks_started, 1);
    assert_eq!(task_snap.tasks_joined, 1);
    assert_eq!(task_snap.task_failures, 0);

    let hop_count_before_probe = sockets_opened.load(Ordering::Acquire);
    assert!(hop_count_before_probe >= 3);

    for seq in 1u32..=8 {
        let payload = seq.to_be_bytes();
        client_conn
            .send_datagram(payload.to_vec().into())
            .expect("send post-hop datagram");
        let echoed = tokio::time::timeout(Duration::from_secs(3), client_conn.read_datagram())
            .await
            .expect("post-hop datagram echo timeout")
            .expect("post-hop datagram echo");
        assert_eq!(&echoed[..], &payload[..]);
    }

    let final_stats = client_conn.stats();
    assert!(final_stats.frame_tx.path_challenge >= 2);
    assert!(final_stats.frame_tx.path_response >= 2);
    assert!(final_stats.frame_tx.retire_connection_id >= 2);
    assert!(final_stats.frame_tx.ping >= 2);

    client_conn.close(0u32.into(), b"done");
    client_endpoint.close(0u32.into(), b"done");
    client_endpoint.wait_idle().await;
    drop(client_conn);
    drop(client_endpoint);
    drop(hopper);
    let close_deadline = Instant::now() + Duration::from_secs(2);
    while sockets_closed.load(Ordering::Acquire) < sockets_opened.load(Ordering::Acquire)
        && Instant::now() < close_deadline
    {
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(
        sockets_closed.load(Ordering::Acquire),
        sockets_opened.load(Ordering::Acquire),
        "all opened client UDP sockets must be closed after shutdown"
    );
    tokio::time::timeout(Duration::from_secs(2), server_task)
        .await
        .expect("server task exit timeout")
        .expect("server task join");
}

fn build_guarded_quic_pair_configs(
    initial_rtt: Duration,
) -> (quinn::ServerConfig, quinn::ClientConfig) {
    let (cert_der, key_der) = generate_ephemeral_localhost_ed25519_cert();
    let mut server_transport = quinn::TransportConfig::default();
    server_transport.datagram_receive_buffer_size(Some(262_144));
    server_transport.datagram_send_buffer_size(262_144);
    server_transport.initial_rtt(initial_rtt);

    let mut client_transport = quinn::TransportConfig::default();
    client_transport.datagram_receive_buffer_size(Some(262_144));
    client_transport.datagram_send_buffer_size(262_144);
    client_transport.initial_rtt(initial_rtt);

    let mut server_cfg =
        quinn::ServerConfig::with_single_cert(vec![cert_der.clone()], key_der).expect("server cfg");
    server_cfg.transport_config(Arc::new(server_transport));
    server_cfg.validate_migrated_peer_address(true);

    let mut roots = RootCertStore::empty();
    roots.add(cert_der).expect("add root cert");
    let mut client_cfg =
        quinn::ClientConfig::with_root_certificates(Arc::new(roots)).expect("client cfg");
    client_cfg.transport_config(Arc::new(client_transport));
    (server_cfg, client_cfg)
}

async fn verify_blackhole_candidate_falls_back_with_zero_datagram_loss() {
    let (server_cfg, client_cfg) = build_guarded_quic_pair_configs(Duration::from_millis(40));
    let s_live = UdpSocket::bind("127.0.0.1:0").expect("bind live server");
    let live_addr = s_live.local_addr().expect("live server addr");
    let blackhole_sock = UdpSocket::bind("127.0.0.1:0").expect("bind blackhole port");
    let blackhole_addr = blackhole_sock.local_addr().expect("blackhole addr");

    let server_endpoint = quinn::Endpoint::new(
        quinn::EndpointConfig::default(),
        Some(server_cfg),
        s_live,
        Arc::new(quinn::TokioRuntime),
    )
    .expect("server endpoint");
    let server_task = tokio::spawn(async move {
        let conn = server_endpoint
            .accept()
            .await
            .expect("incoming")
            .await
            .expect("server handshake");
        while let Ok(payload) = conn.read_datagram().await {
            if conn.send_datagram(payload).is_err() {
                break;
            }
        }
    });

    let sockets_opened = Arc::new(AtomicUsize::new(0));
    let sockets_closed = Arc::new(AtomicUsize::new(0));
    let c_init = UdpSocket::bind("127.0.0.1:0").expect("bind c_init");
    let initial_local = c_init.local_addr().expect("initial local addr");
    let c_init_sock = TrackedUdpSocket::wrap(
        quinn::Runtime::wrap_udp_socket(&quinn::TokioRuntime, c_init).expect("wrap c_init"),
        &sockets_opened,
        &sockets_closed,
    );
    let hopping_plan = NativeQuicHoppingPlan {
        ports: Box::from([(blackhole_addr.port(), blackhole_addr.port())]),
        ips: Box::from([NativeQuicHoppingTargetIp::Single(IpAddr::V4(
            Ipv4Addr::LOCALHOST,
        ))]),
        interval_secs: (1, 1),
    };
    let opened_c = Arc::clone(&sockets_opened);
    let closed_c = Arc::clone(&sockets_closed);
    let dialer: HopDialFn = Arc::new(move |_dest| {
        let opened = Arc::clone(&opened_c);
        let closed = Arc::clone(&closed_c);
        Box::pin(async move {
            let s = UdpSocket::bind("127.0.0.1:0")?;
            let wrapped = quinn::Runtime::wrap_udp_socket(&quinn::TokioRuntime, s)?;
            Ok(TrackedUdpSocket::wrap(wrapped, &opened, &closed))
        })
    });
    let (endpoint_socket, hopper) =
        HoppingController::bind_initial(live_addr, live_addr, c_init_sock, hopping_plan, dialer);
    let client_endpoint = quinn::Endpoint::new_with_abstract_socket(
        quinn::EndpointConfig::default(),
        None,
        endpoint_socket,
        Arc::new(quinn::TokioRuntime),
    )
    .expect("client endpoint");
    let client_conn = client_endpoint
        .connect_with(client_cfg, live_addr, "localhost")
        .expect("connect_with")
        .await
        .expect("client handshake");

    let counters = Arc::new(Counters::default());
    let aux = Arc::new(Tasks::new(Arc::clone(&counters)));
    hopper.start_endpoint_hopping(&client_endpoint, &aux);

    let mut sent = Vec::new();
    let mut echoed = std::collections::HashSet::new();
    let deadline = Instant::now() + Duration::from_secs(10);
    let mut seq: u32 = 1;
    loop {
        sent.push(seq);
        client_conn
            .send_datagram(seq.to_be_bytes().to_vec().into())
            .expect("send continuous datagram during blackhole probe");
        seq += 1;

        let step_end = tokio::time::Instant::now() + Duration::from_millis(20);
        while let Ok(Ok(pkt)) =
            tokio::time::timeout_at(step_end, client_conn.read_datagram()).await
        {
            let got = u32::from_be_bytes([pkt[0], pkt[1], pkt[2], pkt[3]]);
            echoed.insert(got);
        }

        let stats = client_conn.stats();
        if sockets_opened.load(Ordering::Acquire) >= 2
            && stats.frame_tx.retire_connection_id >= 1
            && stats.frame_tx.path_challenge >= 2
            && !client_endpoint.has_candidate_rebind_in_flight()
        {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "blackhole candidate did not time out and retire burned CID within deadline: opened={}, retire_cid={}, challenges={}",
            sockets_opened.load(Ordering::Acquire),
            stats.frame_tx.retire_connection_id,
            stats.frame_tx.path_challenge
        );
    }

    hopper.mark_closed();
    aux.stop_auxiliary().await;
    let settle_in_use_deadline = Instant::now() + Duration::from_secs(1);
    while sockets_opened
        .load(Ordering::Acquire)
        .saturating_sub(sockets_closed.load(Ordering::Acquire))
        != 1
        && Instant::now() < settle_in_use_deadline
    {
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(
        sockets_opened
            .load(Ordering::Acquire)
            .saturating_sub(sockets_closed.load(Ordering::Acquire)),
        1,
        "3 * PTO candidate timeout must immediately release candidate socket back to in_use == 1 while session stays alive"
    );
    let drain_end = tokio::time::Instant::now() + Duration::from_millis(500);
    while echoed.len() < sent.len() {
        let Ok(Ok(pkt)) = tokio::time::timeout_at(drain_end, client_conn.read_datagram()).await
        else {
            break;
        };
        echoed.insert(u32::from_be_bytes([pkt[0], pkt[1], pkt[2], pkt[3]]));
    }
    assert_eq!(
        echoed.len(),
        sent.len(),
        "blackhole candidate timeout must cause zero loss on the active path"
    );
    assert_eq!(
        client_endpoint.local_addr().expect("active local addr"),
        initial_local,
        "active socket must remain unchanged after blackhole candidate rollback"
    );

    drop(blackhole_sock);
    client_conn.close(0u32.into(), b"done");
    client_endpoint.close(0u32.into(), b"done");
    client_endpoint.wait_idle().await;
    drop(client_conn);
    drop(client_endpoint);
    drop(hopper);
    let close_deadline = Instant::now() + Duration::from_secs(2);
    while sockets_closed.load(Ordering::Acquire) < sockets_opened.load(Ordering::Acquire)
        && Instant::now() < close_deadline
    {
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(
        sockets_closed.load(Ordering::Acquire),
        sockets_opened.load(Ordering::Acquire)
    );
    let _ = tokio::time::timeout(Duration::from_secs(2), server_task).await;
}

async fn verify_cid_exhaustion_skips_candidate_gracefully_with_zero_datagram_loss() {
    let (server_cfg, client_cfg) = build_guarded_quic_pair_configs(Duration::from_millis(40));
    let s1 = UdpSocket::bind("127.0.0.1:0").expect("bind s1");
    let s2 = UdpSocket::bind("127.0.0.1:0").expect("bind s2");
    let addr1 = s1.local_addr().expect("addr1");
    let addr2 = s2.local_addr().expect("addr2");
    // Zero-length server CIDs suppress NEW_CONNECTION_ID frames so the client has zero spare
    // remote CIDs in `rem_cids` (`reserve_candidate()` returns `None`).
    let mut server_ep_cfg = quinn::EndpointConfig::default();
    server_ep_cfg.cid_generator(|| Box::new(quinn::ZeroLengthConnectionIdGenerator));
    let server_endpoint = quinn::Endpoint::new(
        server_ep_cfg,
        Some(server_cfg),
        s1,
        Arc::new(quinn::TokioRuntime),
    )
    .expect("server endpoint");
    let _unused_hop_target = s2;
    let server_task = tokio::spawn(async move {
        let conn = server_endpoint
            .accept()
            .await
            .expect("incoming")
            .await
            .expect("server handshake");
        while let Ok(payload) = conn.read_datagram().await {
            if conn.send_datagram(payload).is_err() {
                break;
            }
        }
    });

    let sockets_opened = Arc::new(AtomicUsize::new(0));
    let sockets_closed = Arc::new(AtomicUsize::new(0));
    let c_init = UdpSocket::bind("127.0.0.1:0").expect("bind c_init");
    let initial_local = c_init.local_addr().expect("initial local addr");
    let c_init_sock = TrackedUdpSocket::wrap(
        quinn::Runtime::wrap_udp_socket(&quinn::TokioRuntime, c_init).expect("wrap c_init"),
        &sockets_opened,
        &sockets_closed,
    );
    let hopping_plan = NativeQuicHoppingPlan {
        ports: Box::from([(addr2.port(), addr2.port())]),
        ips: Box::from([NativeQuicHoppingTargetIp::Single(IpAddr::V4(
            Ipv4Addr::LOCALHOST,
        ))]),
        interval_secs: (1, 1),
    };
    let opened_c = Arc::clone(&sockets_opened);
    let closed_c = Arc::clone(&sockets_closed);
    let dialer: HopDialFn = Arc::new(move |_dest| {
        let opened = Arc::clone(&opened_c);
        let closed = Arc::clone(&closed_c);
        Box::pin(async move {
            let s = UdpSocket::bind("127.0.0.1:0")?;
            let wrapped = quinn::Runtime::wrap_udp_socket(&quinn::TokioRuntime, s)?;
            Ok(TrackedUdpSocket::wrap(wrapped, &opened, &closed))
        })
    });
    let (endpoint_socket, hopper) =
        HoppingController::bind_initial(addr1, addr1, c_init_sock, hopping_plan, dialer);
    let client_endpoint = quinn::Endpoint::new_with_abstract_socket(
        quinn::EndpointConfig::default(),
        None,
        endpoint_socket,
        Arc::new(quinn::TokioRuntime),
    )
    .expect("client endpoint");
    let client_conn = client_endpoint
        .connect_with(client_cfg, addr1, "localhost")
        .expect("connect_with")
        .await
        .expect("client handshake");

    let counters = Arc::new(Counters::default());
    let aux = Arc::new(Tasks::new(Arc::clone(&counters)));
    hopper.start_endpoint_hopping(&client_endpoint, &aux);

    let mut sent = Vec::new();
    let mut echoed = std::collections::HashSet::new();
    let deadline = Instant::now() + Duration::from_secs(8);
    let mut seq: u32 = 1;
    loop {
        sent.push(seq);
        client_conn
            .send_datagram(seq.to_be_bytes().to_vec().into())
            .expect("send datagram under CID limit 1");
        seq += 1;
        let step_end = tokio::time::Instant::now() + Duration::from_millis(25);
        while let Ok(Ok(pkt)) =
            tokio::time::timeout_at(step_end, client_conn.read_datagram()).await
        {
            echoed.insert(u32::from_be_bytes([pkt[0], pkt[1], pkt[2], pkt[3]]));
        }
        if sockets_opened.load(Ordering::Acquire) >= 3
            && sockets_closed.load(Ordering::Acquire) >= 2
        {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "skipped candidate sockets did not open and immediately close under CID limit 1 (opened={}, closed={})",
            sockets_opened.load(Ordering::Acquire),
            sockets_closed.load(Ordering::Acquire)
        );
    }

    hopper.mark_closed();
    aux.stop_auxiliary().await;
    assert_eq!(
        sockets_opened
            .load(Ordering::Acquire)
            .saturating_sub(sockets_closed.load(Ordering::Acquire)),
        1,
        "zero-spare-CID candidate skip must immediately release candidate socket back to in_use == 1"
    );
    let drain_end = tokio::time::Instant::now() + Duration::from_millis(500);
    while echoed.len() < sent.len() {
        let Ok(Ok(pkt)) = tokio::time::timeout_at(drain_end, client_conn.read_datagram()).await
        else {
            break;
        };
        echoed.insert(u32::from_be_bytes([pkt[0], pkt[1], pkt[2], pkt[3]]));
    }
    assert_eq!(echoed.len(), sent.len());
    assert_eq!(client_conn.stats().frame_tx.path_challenge, 0);
    assert_eq!(
        client_endpoint.local_addr().expect("active local addr"),
        initial_local
    );

    client_conn.close(0u32.into(), b"done");
    client_endpoint.close(0u32.into(), b"done");
    client_endpoint.wait_idle().await;
    drop(client_conn);
    drop(client_endpoint);
    drop(hopper);
    let close_deadline = Instant::now() + Duration::from_secs(2);
    while sockets_closed.load(Ordering::Acquire) < sockets_opened.load(Ordering::Acquire)
        && Instant::now() < close_deadline
    {
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(
        sockets_closed.load(Ordering::Acquire),
        sockets_opened.load(Ordering::Acquire)
    );
    let _ = tokio::time::timeout(Duration::from_secs(2), server_task).await;
}

async fn verify_reflected_path_response_on_old_socket_never_validates_candidate() {
    let (server_cfg, client_cfg) = build_guarded_quic_pair_configs(Duration::from_millis(40));
    let s_server = UdpSocket::bind("127.0.0.1:0").expect("bind server");
    let server_addr = s_server.local_addr().expect("server addr");
    let server_endpoint = quinn::Endpoint::new(
        quinn::EndpointConfig::default(),
        Some(server_cfg),
        s_server,
        Arc::new(quinn::TokioRuntime),
    )
    .expect("server endpoint");
    let server_task = tokio::spawn(async move {
        let conn = server_endpoint
            .accept()
            .await
            .expect("incoming")
            .await
            .expect("server handshake");
        while let Ok(payload) = conn.read_datagram().await {
            if conn.send_datagram(payload).is_err() {
                break;
            }
        }
    });

    // Relay forwards candidate probes to `server_addr`, receives the server's authentic 1-RTT
    // encrypted `PATH_RESPONSE`, and deliberately reflects it back to the OLD active client
    // socket instead of the candidate socket (simulating an asymmetric/one-way candidate socket
    // with response reflection).
    let relay_sock = Arc::new(
        tokio::net::UdpSocket::bind("127.0.0.1:0")
            .await
            .expect("bind reflection relay"),
    );
    let relay_port = relay_sock.local_addr().expect("relay addr").port();
    let relay_stop = Arc::new(AtomicBool::new(false));
    let reflected_count = Arc::new(AtomicUsize::new(0));
    let relay_stop_w = Arc::clone(&relay_stop);
    let relay_sock_w = Arc::clone(&relay_sock);
    let reflected_w = Arc::clone(&reflected_count);
    let relay_task = tokio::spawn(async move {
        let primary_backend = Arc::new(
            tokio::net::UdpSocket::bind("127.0.0.1:0")
                .await
                .expect("primary backend"),
        );
        let cand_backend = Arc::new(
            tokio::net::UdpSocket::bind("127.0.0.1:0")
                .await
                .expect("candidate backend"),
        );
        let mut primary_client: Option<SocketAddr> = None;
        let mut up_buf = vec![0u8; 4096];
        let mut p_buf = vec![0u8; 4096];
        let mut c_buf = vec![0u8; 4096];
        while !relay_stop_w.load(Ordering::Acquire) {
            tokio::select! {
                res = tokio::time::timeout(Duration::from_millis(40), relay_sock_w.recv_from(&mut up_buf)) => {
                    let Ok(Ok((len, src))) = res else { continue; };
                    let first = *primary_client.get_or_insert(src);
                    if src == first {
                        let _ = primary_backend.send_to(&up_buf[..len], server_addr).await;
                    } else {
                        let _ = cand_backend.send_to(&up_buf[..len], server_addr).await;
                    }
                }
                res = tokio::time::timeout(Duration::from_millis(40), primary_backend.recv_from(&mut p_buf)) => {
                    let Ok(Ok((len, _))) = res else { continue; };
                    if let Some(dst) = primary_client {
                        let _ = relay_sock_w.send_to(&p_buf[..len], dst).await;
                    }
                }
                res = tokio::time::timeout(Duration::from_millis(40), cand_backend.recv_from(&mut c_buf)) => {
                    let Ok(Ok((len, _))) = res else { continue; };
                    // Reflect the authentic encrypted server probe response onto the OLD client port!
                    if let Some(old_dst) = primary_client {
                        reflected_w.fetch_add(1, Ordering::AcqRel);
                        let _ = relay_sock_w.send_to(&c_buf[..len], old_dst).await;
                    }
                }
            }
        }
    });

    let c_init = UdpSocket::bind("127.0.0.1:0").expect("bind c_init");
    let initial_local = c_init.local_addr().expect("initial local addr");
    let c_init_sock =
        quinn::Runtime::wrap_udp_socket(&quinn::TokioRuntime, c_init).expect("wrap c_init");
    let relay_dest = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), relay_port);
    let hopping_plan = NativeQuicHoppingPlan {
        ports: Box::from([(relay_port, relay_port)]),
        ips: Box::from([NativeQuicHoppingTargetIp::Single(IpAddr::V4(
            Ipv4Addr::LOCALHOST,
        ))]),
        interval_secs: (1, 1),
    };
    let dialer: HopDialFn = Arc::new(|_dest| {
        Box::pin(async move {
            let s = UdpSocket::bind("127.0.0.1:0")?;
            quinn::Runtime::wrap_udp_socket(&quinn::TokioRuntime, s)
        })
    });
    let (endpoint_socket, hopper) =
        HoppingController::bind_initial(relay_dest, relay_dest, c_init_sock, hopping_plan, dialer);
    let client_endpoint = quinn::Endpoint::new_with_abstract_socket(
        quinn::EndpointConfig::default(),
        None,
        endpoint_socket,
        Arc::new(quinn::TokioRuntime),
    )
    .expect("client endpoint");
    let client_conn = client_endpoint
        .connect_with(client_cfg, relay_dest, "localhost")
        .expect("connect_with")
        .await
        .expect("client handshake");

    let counters = Arc::new(Counters::default());
    let aux = Arc::new(Tasks::new(Arc::clone(&counters)));
    hopper.start_endpoint_hopping(&client_endpoint, &aux);

    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        let stats = client_conn.stats();
        if reflected_count.load(Ordering::Acquire) >= 2
            && stats.frame_tx.retire_connection_id >= 1
            && !client_endpoint.has_candidate_rebind_in_flight()
        {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "reflected PATH_RESPONSE candidate did not time out cleanly: reflected={}, retire_cid={}",
            reflected_count.load(Ordering::Acquire),
            stats.frame_tx.retire_connection_id
        );
        tokio::time::sleep(Duration::from_millis(25)).await;
    }

    hopper.mark_closed();
    aux.stop_auxiliary().await;
    // Candidate MUST NOT have been promoted onto `client_endpoint`!
    assert_eq!(
        client_endpoint.local_addr().expect("active local addr"),
        initial_local,
        "PATH_RESPONSE reflected onto old socket must NEVER falsely validate candidate socket"
    );

    client_conn
        .send_datagram(b"still-on-primary".as_slice().into())
        .expect("send datagram on preserved active socket");
    let echoed = tokio::time::timeout(Duration::from_secs(2), client_conn.read_datagram())
        .await
        .expect("active datagram timeout")
        .expect("active datagram echo");
    assert_eq!(&echoed[..], b"still-on-primary");

    client_conn.close(0u32.into(), b"done");
    client_endpoint.close(0u32.into(), b"done");
    client_endpoint.wait_idle().await;
    relay_stop.store(true, Ordering::Release);
    let _ = relay_task.await;
    let _ = tokio::time::timeout(Duration::from_secs(2), server_task).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn candidate_hopping_blackhole_timeout_and_cid_exhaustion_preserve_active_path_and_close_sockets()
{
    verify_blackhole_candidate_falls_back_with_zero_datagram_loss().await;
    verify_cid_exhaustion_skips_candidate_gracefully_with_zero_datagram_loss().await;
    verify_reflected_path_response_on_old_socket_never_validates_candidate().await;
}

struct DelayedRelayGuard {
    port_a: u16,
    port_b: u16,
    observed_paths: Arc<AtomicUsize>,
    stop: Arc<AtomicBool>,
    handles: Vec<tokio::task::JoinHandle<()>>,
    pacer: tokio::task::JoinHandle<()>,
}

impl DelayedRelayGuard {
    async fn shutdown(self) {
        self.stop.store(true, Ordering::Release);
        for h in self.handles {
            let _ = h.await;
        }
        self.pacer.abort();
    }
}

async fn spawn_delayed_fifo_relay(server_addr: SocketAddr, one_way: Duration) -> DelayedRelayGuard {
    let relay_a = Arc::new(tokio::net::UdpSocket::bind("127.0.0.1:0").await.expect("relay a"));
    let relay_b = Arc::new(tokio::net::UdpSocket::bind("127.0.0.1:0").await.expect("relay b"));
    let port_a = relay_a.local_addr().expect("relay a addr").port();
    let port_b = relay_b.local_addr().expect("relay b addr").port();
    let relay_stop = Arc::new(AtomicBool::new(false));
    let observed_paths = Arc::new(AtomicUsize::new(0));

    let (delay_tx, mut delay_rx) = tokio::sync::mpsc::unbounded_channel::<(
        tokio::time::Instant,
        Arc<tokio::net::UdpSocket>,
        Vec<u8>,
        SocketAddr,
    )>();
    let pacer = tokio::spawn(async move {
        while let Some((deliver_at, sock, pkt, dst)) = delay_rx.recv().await {
            tokio::time::sleep_until(deliver_at).await;
            let _ = sock.send_to(&pkt, dst).await;
        }
    });

    let mut handles = Vec::new();
    for listener in [Arc::clone(&relay_a), Arc::clone(&relay_b)] {
        let stop_flag = Arc::clone(&relay_stop);
        let paths_count = Arc::clone(&observed_paths);
        let tx_queue = delay_tx.clone();
        handles.push(tokio::spawn(async move {
            let mut client_map: std::collections::HashMap<
                SocketAddr,
                Arc<tokio::net::UdpSocket>,
            > = std::collections::HashMap::new();
            let mut buf = vec![0u8; 4096];
            while !stop_flag.load(Ordering::Acquire) {
                let Ok(Ok((len, client_addr))) =
                    tokio::time::timeout(Duration::from_millis(50), listener.recv_from(&mut buf))
                        .await
                else {
                    continue;
                };
                let backend = if let Some(existing) = client_map.get(&client_addr) {
                    Arc::clone(existing)
                } else {
                    let b = Arc::new(
                        tokio::net::UdpSocket::bind("127.0.0.1:0")
                            .await
                            .expect("bind relay backend"),
                    );
                    paths_count.fetch_add(1, Ordering::AcqRel);
                    client_map.insert(client_addr, Arc::clone(&b));
                    let b_rx = Arc::clone(&b);
                    let listener_tx = Arc::clone(&listener);
                    let stop_rx = Arc::clone(&stop_flag);
                    let down_queue = tx_queue.clone();
                    tokio::spawn(async move {
                        let mut dbuf = vec![0u8; 4096];
                        while !stop_rx.load(Ordering::Acquire) {
                            let Ok(Ok((dlen, _))) = tokio::time::timeout(
                                Duration::from_millis(50),
                                b_rx.recv_from(&mut dbuf),
                            )
                            .await
                            else {
                                continue;
                            };
                            let _ = down_queue.send((
                                tokio::time::Instant::now() + one_way,
                                Arc::clone(&listener_tx),
                                dbuf[..dlen].to_vec(),
                                client_addr,
                            ));
                        }
                    });
                    b
                };
                let _ = tx_queue.send((
                    tokio::time::Instant::now() + one_way,
                    backend,
                    buf[..len].to_vec(),
                    server_addr,
                ));
            }
        }));
    }
    drop(delay_tx);

    DelayedRelayGuard {
        port_a,
        port_b,
        observed_paths,
        stop: relay_stop,
        handles,
        pacer,
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn delayed_link_candidate_hopping_delivers_continuous_and_idle_edge_datagrams_with_zero_loss()
{
    let (server_cfg, client_cfg) = build_guarded_quic_pair_configs(Duration::from_millis(100));
    let s_server = UdpSocket::bind("127.0.0.1:0").expect("bind delayed server");
    let server_addr = s_server.local_addr().expect("server addr");
    let server_endpoint = quinn::Endpoint::new(
        quinn::EndpointConfig::default(),
        Some(server_cfg),
        s_server,
        Arc::new(quinn::TokioRuntime),
    )
    .expect("server endpoint");
    let server_task = tokio::spawn(async move {
        let conn = server_endpoint
            .accept()
            .await
            .expect("incoming")
            .await
            .expect("server handshake");
        while let Ok(payload) = conn.read_datagram().await {
            if conn.send_datagram(payload).is_err() {
                break;
            }
        }
    });

    // Bidirectional 100ms RTT (50ms one-way) FIFO lossless UDP relay.
    let relay = spawn_delayed_fifo_relay(server_addr, Duration::from_millis(50)).await;
    let port_a = relay.port_a;
    let port_b = relay.port_b;
    let observed_paths = Arc::clone(&relay.observed_paths);

    let c_init = UdpSocket::bind("127.0.0.1:0").expect("bind c_init");
    let c_init_sock =
        quinn::Runtime::wrap_udp_socket(&quinn::TokioRuntime, c_init).expect("wrap c_init");
    let initial_dest = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port_a);
    let hopping_plan = NativeQuicHoppingPlan {
        ports: Box::from([(port_a, port_a), (port_b, port_b)]),
        ips: Box::from([NativeQuicHoppingTargetIp::Single(IpAddr::V4(
            Ipv4Addr::LOCALHOST,
        ))]),
        interval_secs: (1, 1),
    };
    let dialer: HopDialFn = Arc::new(|_dest| {
        Box::pin(async move {
            let s = UdpSocket::bind("127.0.0.1:0")?;
            quinn::Runtime::wrap_udp_socket(&quinn::TokioRuntime, s)
        })
    });
    let (endpoint_socket, hopper) = HoppingController::bind_initial(
        initial_dest,
        initial_dest,
        c_init_sock,
        hopping_plan,
        dialer,
    );
    let client_endpoint = quinn::Endpoint::new_with_abstract_socket(
        quinn::EndpointConfig::default(),
        None,
        endpoint_socket,
        Arc::new(quinn::TokioRuntime),
    )
    .expect("client endpoint");
    let client_conn = client_endpoint
        .connect_with(client_cfg, initial_dest, "localhost")
        .expect("connect_with")
        .await
        .expect("client handshake over 80ms RTT link");

    let counters = Arc::new(Counters::default());
    let aux = Arc::new(Tasks::new(Arc::clone(&counters)));
    hopper.start_endpoint_hopping(&client_endpoint, &aux);

    let mut sent = Vec::new();
    let mut echoed = std::collections::HashSet::new();
    let deadline = Instant::now() + Duration::from_secs(12);
    let mut seq: u32 = 1;
    let mut post_second_hop_sent = 0usize;
    loop {
        sent.push(seq);
        client_conn
            .send_datagram(seq.to_be_bytes().to_vec().into())
            .expect("send continuous datagram over 80ms RTT hopping link");
        seq += 1;

        let tick_end = tokio::time::Instant::now() + Duration::from_millis(20);
        while let Ok(Ok(pkt)) =
            tokio::time::timeout_at(tick_end, client_conn.read_datagram()).await
        {
            echoed.insert(u32::from_be_bytes([pkt[0], pkt[1], pkt[2], pkt[3]]));
        }

        let stats = client_conn.stats();
        if observed_paths.load(Ordering::Acquire) >= 3 && stats.frame_tx.retire_connection_id >= 2 {
            post_second_hop_sent += 1;
            if post_second_hop_sent >= 10 {
                break;
            }
        }
        assert!(
            Instant::now() < deadline,
            "timed out waiting for >= 2 validated hops on 80ms RTT link: paths={}, retire_cid={}",
            observed_paths.load(Ordering::Acquire),
            stats.frame_tx.retire_connection_id
        );
    }

    // Idle-hop immediate first-packet edge test at 100ms RTT: wait silently until the relay
    // observes the very first packet (`PATH_CHALLENGE`) from the next candidate client port
    // (100ms before `PATH_RESPONSE` can return!), and inject an application datagram immediately.
    let paths_before_idle = observed_paths.load(Ordering::Acquire);
    let edge_deadline = Instant::now() + Duration::from_secs(5);
    while observed_paths.load(Ordering::Acquire) <= paths_before_idle {
        assert!(
            Instant::now() < edge_deadline,
            "timed out waiting for idle candidate probe on 100ms RTT link"
        );
        tokio::time::sleep(Duration::from_millis(2)).await;
    }
    let edge_seq = seq;
    sent.push(edge_seq);
    client_conn
        .send_datagram(edge_seq.to_be_bytes().to_vec().into())
        .expect("send immediate idle-edge datagram while candidate is pre-validating");

    hopper.mark_closed();
    aux.stop_auxiliary().await;
    let drain_end = tokio::time::Instant::now() + Duration::from_secs(2);
    while echoed.len() < sent.len() {
        let Ok(Ok(pkt)) = tokio::time::timeout_at(drain_end, client_conn.read_datagram()).await
        else {
            break;
        };
        echoed.insert(u32::from_be_bytes([pkt[0], pkt[1], pkt[2], pkt[3]]));
    }

    let missing: Vec<u32> = sent
        .iter()
        .copied()
        .filter(|s| !echoed.contains(s))
        .collect();
    assert!(
        missing.is_empty(),
        "zero datagram drops required across 100ms RTT continuous + idle-edge candidate path migrations: sent={}, echoed={}, missing={missing:?}",
        sent.len(),
        echoed.len()
    );

    client_conn.close(0u32.into(), b"done");
    client_endpoint.close(0u32.into(), b"done");
    client_endpoint.wait_idle().await;
    relay.shutdown().await;
    let _ = tokio::time::timeout(Duration::from_secs(2), server_task).await;
}

fn spawn_multi_port_hopping_echo_server(
    server_cfg: quinn::ServerConfig,
) -> (SocketAddr, SocketAddr, tokio::task::JoinHandle<()>) {
    let s1 = UdpSocket::bind("127.0.0.1:0").expect("bind s1");
    let s2 = UdpSocket::bind("127.0.0.1:0").expect("bind s2");
    let addr1 = s1.local_addr().expect("addr1");
    let addr2 = s2.local_addr().expect("addr2");
    let ws1 = quinn::Runtime::wrap_udp_socket(&quinn::TokioRuntime, s1).expect("wrap s1");
    let ws2 = quinn::Runtime::wrap_udp_socket(&quinn::TokioRuntime, s2).expect("wrap s2");
    let multi = crate::MultiSocketUdpAdapter::new(vec![ws1, ws2]);
    let server_endpoint = quinn::Endpoint::new_with_abstract_socket(
        quinn::EndpointConfig::default(),
        Some(server_cfg),
        multi,
        Arc::new(quinn::TokioRuntime),
    )
    .expect("server endpoint");
    let task = tokio::spawn(async move {
        let conn = server_endpoint
            .accept()
            .await
            .expect("incoming")
            .await
            .expect("server handshake");
        let conn_dgram = conn.clone();
        let dgram_task = tokio::spawn(async move {
            while let Ok(payload) = conn_dgram.read_datagram().await {
                if conn_dgram.send_datagram(payload).is_err() {
                    break;
                }
            }
        });
        while let Ok((mut send, mut recv)) = conn.accept_bi().await {
            tokio::spawn(async move {
                if let Ok(data) = recv.read_to_end(4096).await {
                    let _ = send.write_all(&data).await;
                    let _ = send.finish();
                }
            });
        }
        let _ = dgram_task.await;
    });
    (addr1, addr2, task)
}

async fn verify_cap_two_completes_three_hops_and_returns_in_use_to_one(idle_between_hops: bool) {
    let (server_cfg, client_cfg) = build_guarded_quic_pair_configs(Duration::from_millis(40));
    let (addr1, addr2, server_task) = spawn_multi_port_hopping_echo_server(server_cfg);

    let sockets_opened = Arc::new(AtomicUsize::new(0));
    let sockets_closed = Arc::new(AtomicUsize::new(0));
    let peak_in_use = Arc::new(AtomicUsize::new(0));

    let c_init = UdpSocket::bind("127.0.0.1:0").expect("bind c_init");
    let initial_local = c_init.local_addr().expect("initial local addr");
    let c_init_sock = TrackedUdpSocket::wrap(
        quinn::Runtime::wrap_udp_socket(&quinn::TokioRuntime, c_init).expect("wrap c_init"),
        &sockets_opened,
        &sockets_closed,
    );
    peak_in_use.store(1, Ordering::Release);

    // 3s hop interval > 2s `prev_socket` drain window so every hop's superseded socket
    // (starting with initial `S0`!) MUST drop back to `in_use == 1` before the next hop dials.
    let hopping_plan = NativeQuicHoppingPlan {
        ports: Box::from([(addr1.port(), addr1.port()), (addr2.port(), addr2.port())]),
        ips: Box::from([NativeQuicHoppingTargetIp::Single(IpAddr::V4(
            Ipv4Addr::LOCALHOST,
        ))]),
        interval_secs: (3, 3),
    };
    let opened_c = Arc::clone(&sockets_opened);
    let closed_c = Arc::clone(&sockets_closed);
    let peak_c = Arc::clone(&peak_in_use);
    let dialer: HopDialFn = Arc::new(move |_dest| {
        let opened = Arc::clone(&opened_c);
        let closed = Arc::clone(&closed_c);
        let peak = Arc::clone(&peak_c);
        Box::pin(async move {
            let in_use = opened
                .load(Ordering::Acquire)
                .saturating_sub(closed.load(Ordering::Acquire));
            // Enforce strict `maxOutboundConnections = 2`: reject any dial when 2 sockets are live.
            if in_use >= 2 {
                return Err(io::Error::new(
                    io::ErrorKind::WouldBlock,
                    "outbound socket cap=2 exhausted",
                ));
            }
            let s = UdpSocket::bind("127.0.0.1:0")?;
            let wrapped = quinn::Runtime::wrap_udp_socket(&quinn::TokioRuntime, s)?;
            let tracked = TrackedUdpSocket::wrap(wrapped, &opened, &closed);
            let now_in_use = opened
                .load(Ordering::Acquire)
                .saturating_sub(closed.load(Ordering::Acquire));
            peak.fetch_max(now_in_use, Ordering::AcqRel);
            Ok(tracked)
        })
    });

    let (endpoint_socket, controller) =
        HoppingController::bind_initial(addr1, addr1, c_init_sock, hopping_plan, dialer);
    // Simulate `SessionResources::hopper: OnceLock<Arc<HoppingController>>` holding a strong Arc
    // for the entire lifetime of the session.
    let retained_in_resources: std::sync::OnceLock<Arc<HoppingController>> =
        std::sync::OnceLock::new();
    retained_in_resources
        .set(Arc::clone(&controller))
        .expect("install controller in OnceLock");

    let client_endpoint = quinn::Endpoint::new_with_abstract_socket(
        quinn::EndpointConfig::default(),
        None,
        endpoint_socket,
        Arc::new(quinn::TokioRuntime),
    )
    .expect("client endpoint");
    let client_conn = client_endpoint
        .connect_with(client_cfg, addr1, "localhost")
        .expect("connect_with")
        .await
        .expect("client handshake");

    let counters = Arc::new(Counters::default());
    let aux = Arc::new(Tasks::new(Arc::clone(&counters)));
    controller.start_endpoint_hopping(&client_endpoint, &aux);

    let deadline = Instant::now() + Duration::from_secs(18);
    let mut seq: u32 = 1;
    let mut observed_post_hop1_return_to_one = false;
    loop {
        if !idle_between_hops {
            client_conn
                .send_datagram(seq.to_be_bytes().to_vec().into())
                .expect("send active datagram");
            seq += 1;
            let echoed = tokio::time::timeout(Duration::from_secs(2), client_conn.read_datagram())
                .await
                .expect("active datagram timeout")
                .expect("active datagram echo");
            assert_eq!(echoed.len(), 4);
        }

        let opened = sockets_opened.load(Ordering::Acquire);
        let closed = sockets_closed.load(Ordering::Acquire);
        let in_use = opened.saturating_sub(closed);
        peak_in_use.fetch_max(in_use, Ordering::AcqRel);
        if opened >= 2 && closed >= 1 && in_use == 1 {
            observed_post_hop1_return_to_one = true;
        }
        if opened >= 4 && closed >= 3 && in_use == 1 {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "cap=2 hopping (idle={idle_between_hops}) did not complete >= 3 hops and return to in_use == 1: opened={opened}, closed={closed}, in_use={in_use}"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }

    assert!(
        observed_post_hop1_return_to_one,
        "initial socket S0 must release back to in_use == 1 after Hop 1 drain (idle={idle_between_hops})"
    );
    assert!(
        peak_in_use.load(Ordering::Acquire) <= 2,
        "runtime peak in_use exceeded cap=2 (idle={idle_between_hops}, peak={})",
        peak_in_use.load(Ordering::Acquire)
    );
    assert_ne!(
        client_endpoint.local_addr().expect("rotated local addr"),
        initial_local
    );

    // Confirm post-3rd-hop stream + datagram round-trip on the single surviving QUIC connection.
    {
        let (mut send, mut recv) = client_conn.open_bi().await.expect("post-3rd-hop stream");
        send.write_all(b"cap2-three-hops-ok")
            .await
            .expect("write stream");
        send.finish().expect("finish stream");
        let got = tokio::time::timeout(Duration::from_secs(3), recv.read_to_end(256))
            .await
            .expect("stream timeout")
            .expect("read stream");
        assert_eq!(got, b"cap2-three-hops-ok");
    }

    controller.mark_closed();
    aux.stop_auxiliary().await;
    client_conn.close(0u32.into(), b"done");
    client_endpoint.close(0u32.into(), b"done");
    client_endpoint.wait_idle().await;
    drop((client_conn, client_endpoint, controller, retained_in_resources));
    let close_deadline = Instant::now() + Duration::from_secs(2);
    while sockets_closed.load(Ordering::Acquire) < sockets_opened.load(Ordering::Acquire)
        && Instant::now() < close_deadline
    {
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(
        sockets_closed.load(Ordering::Acquire),
        sockets_opened.load(Ordering::Acquire)
    );
    let _ = tokio::time::timeout(Duration::from_secs(2), server_task).await;
}

async fn verify_cap_one_skips_hop_dials_safely_while_initial_socket_serves() {
    let (server_cfg, client_cfg) = build_guarded_quic_pair_configs(Duration::from_millis(40));
    let (addr1, addr2, server_task) = spawn_multi_port_hopping_echo_server(server_cfg);

    let sockets_opened = Arc::new(AtomicUsize::new(0));
    let sockets_closed = Arc::new(AtomicUsize::new(0));
    let denied_attempts = Arc::new(AtomicUsize::new(0));

    let c_init = UdpSocket::bind("127.0.0.1:0").expect("bind c_init");
    let initial_local = c_init.local_addr().expect("initial local addr");
    let c_init_sock = TrackedUdpSocket::wrap(
        quinn::Runtime::wrap_udp_socket(&quinn::TokioRuntime, c_init).expect("wrap c_init"),
        &sockets_opened,
        &sockets_closed,
    );

    let hopping_plan = NativeQuicHoppingPlan {
        ports: Box::from([(addr2.port(), addr2.port())]),
        ips: Box::from([NativeQuicHoppingTargetIp::Single(IpAddr::V4(
            Ipv4Addr::LOCALHOST,
        ))]),
        interval_secs: (1, 1),
    };
    let opened_c = Arc::clone(&sockets_opened);
    let closed_c = Arc::clone(&sockets_closed);
    let denied_c = Arc::clone(&denied_attempts);
    let dialer: HopDialFn = Arc::new(move |_dest| {
        let opened = Arc::clone(&opened_c);
        let closed = Arc::clone(&closed_c);
        let denied = Arc::clone(&denied_c);
        Box::pin(async move {
            let in_use = opened
                .load(Ordering::Acquire)
                .saturating_sub(closed.load(Ordering::Acquire));
            if in_use >= 1 {
                denied.fetch_add(1, Ordering::AcqRel);
                return Err(io::Error::new(
                    io::ErrorKind::WouldBlock,
                    "outbound socket cap=1 exhausted",
                ));
            }
            let s = UdpSocket::bind("127.0.0.1:0")?;
            let wrapped = quinn::Runtime::wrap_udp_socket(&quinn::TokioRuntime, s)?;
            Ok(TrackedUdpSocket::wrap(wrapped, &opened, &closed))
        })
    });

    let (endpoint_socket, controller) =
        HoppingController::bind_initial(addr1, addr1, c_init_sock, hopping_plan, dialer);
    let client_endpoint = quinn::Endpoint::new_with_abstract_socket(
        quinn::EndpointConfig::default(),
        None,
        endpoint_socket,
        Arc::new(quinn::TokioRuntime),
    )
    .expect("client endpoint");
    let client_conn = client_endpoint
        .connect_with(client_cfg, addr1, "localhost")
        .expect("connect_with")
        .await
        .expect("client handshake");

    let counters = Arc::new(Counters::default());
    let aux = Arc::new(Tasks::new(Arc::clone(&counters)));
    controller.start_endpoint_hopping(&client_endpoint, &aux);

    let deadline = Instant::now() + Duration::from_secs(6);
    let mut seq: u32 = 1;
    while denied_attempts.load(Ordering::Acquire) < 2 {
        assert!(
            Instant::now() < deadline,
            "cap=1 hopping did not observe >= 2 skipped hop dial attempts"
        );
        client_conn
            .send_datagram(seq.to_be_bytes().to_vec().into())
            .expect("send datagram under cap=1");
        let echoed = tokio::time::timeout(Duration::from_secs(2), client_conn.read_datagram())
            .await
            .expect("datagram timeout under cap=1")
            .expect("datagram echo under cap=1");
        assert_eq!(echoed.as_ref(), &seq.to_be_bytes());
        seq += 1;
        tokio::time::sleep(Duration::from_millis(50)).await;
    }

    assert_eq!(sockets_opened.load(Ordering::Acquire), 1);
    assert_eq!(sockets_closed.load(Ordering::Acquire), 0);
    assert_eq!(
        client_endpoint.local_addr().expect("local addr"),
        initial_local
    );
    {
        let (mut send, mut recv) = client_conn.open_bi().await.expect("post-skip stream");
        send.write_all(b"cap1-still-serving")
            .await
            .expect("write stream");
        send.finish().expect("finish stream");
        let got = tokio::time::timeout(Duration::from_secs(3), recv.read_to_end(256))
            .await
            .expect("stream timeout")
            .expect("read stream");
        assert_eq!(got, b"cap1-still-serving");
    }

    controller.mark_closed();
    aux.stop_auxiliary().await;
    client_conn.close(0u32.into(), b"done");
    client_endpoint.close(0u32.into(), b"done");
    client_endpoint.wait_idle().await;
    drop((client_conn, client_endpoint, controller));
    let close_deadline = Instant::now() + Duration::from_secs(2);
    while sockets_closed.load(Ordering::Acquire) < 1 && Instant::now() < close_deadline {
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(sockets_opened.load(Ordering::Acquire), 1);
    assert_eq!(sockets_closed.load(Ordering::Acquire), 1);
    let _ = tokio::time::timeout(Duration::from_secs(2), server_task).await;
}

async fn verify_cancelled_candidate_immediately_releases_back_to_in_use_one() {
    let (server_cfg, client_cfg) = build_guarded_quic_pair_configs(Duration::from_millis(400));
    let (addr1, _addr2, server_task) = spawn_multi_port_hopping_echo_server(server_cfg);
    let silent_sock = UdpSocket::bind("127.0.0.1:0").expect("bind silent");
    let silent_addr = silent_sock.local_addr().expect("silent addr");

    let sockets_opened = Arc::new(AtomicUsize::new(0));
    let sockets_closed = Arc::new(AtomicUsize::new(0));
    let c_init = UdpSocket::bind("127.0.0.1:0").expect("bind c_init");
    let c_init_sock = TrackedUdpSocket::wrap(
        quinn::Runtime::wrap_udp_socket(&quinn::TokioRuntime, c_init).expect("wrap c_init"),
        &sockets_opened,
        &sockets_closed,
    );
    let hopping_plan = NativeQuicHoppingPlan {
        ports: Box::from([(addr1.port(), addr1.port())]),
        ips: Box::from([NativeQuicHoppingTargetIp::Single(IpAddr::V4(
            Ipv4Addr::LOCALHOST,
        ))]),
        interval_secs: (0, 0),
    };
    let dialer: HopDialFn = Arc::new(|_dest| {
        Box::pin(async { Err(io::Error::other("manual candidate staging test")) })
    });
    let (endpoint_socket, _controller) =
        HoppingController::bind_initial(addr1, addr1, c_init_sock, hopping_plan, dialer);
    let client_endpoint = quinn::Endpoint::new_with_abstract_socket(
        quinn::EndpointConfig::default(),
        None,
        endpoint_socket,
        Arc::new(quinn::TokioRuntime),
    )
    .expect("client endpoint");
    let client_conn = client_endpoint
        .connect_with(client_cfg, addr1, "localhost")
        .expect("connect_with")
        .await
        .expect("client handshake");

    // Stage a silent candidate socket (bringing `in_use` to `2`), then cancel/supersede it via
    // `rebind_abstract` onto a replacement live socket and confirm the cancelled candidate drops!
    let c_cand = UdpSocket::bind("127.0.0.1:0").expect("bind c_cand");
    let cand_tracked = TrackedUdpSocket::wrap(
        quinn::Runtime::wrap_udp_socket(&quinn::TokioRuntime, c_cand).expect("wrap c_cand"),
        &sockets_opened,
        &sockets_closed,
    );
    let cand_wrapped: Arc<dyn AsyncUdpSocket> = Arc::new(HopCandidateSocket {
        inner: cand_tracked,
        canonical_remote: addr1,
        destination: silent_addr,
    });
    client_endpoint
        .begin_rebind_abstract(cand_wrapped)
        .expect("stage silent candidate");
    assert_eq!(sockets_opened.load(Ordering::Acquire), 2);
    assert!(client_endpoint.has_candidate_rebind_in_flight());

    // Supersede with a fresh reachable candidate; the superseded silent candidate must drop right away (`closed >= 1`).
    let c_live = UdpSocket::bind("127.0.0.1:0").expect("bind c_live");
    let live_tracked = TrackedUdpSocket::wrap(
        quinn::Runtime::wrap_udp_socket(&quinn::TokioRuntime, c_live).expect("wrap c_live"),
        &sockets_opened,
        &sockets_closed,
    );
    let live_wrapped: Arc<dyn AsyncUdpSocket> = Arc::new(HopCandidateSocket {
        inner: live_tracked,
        canonical_remote: addr1,
        destination: addr1,
    });
    client_endpoint
        .begin_rebind_abstract(live_wrapped)
        .expect("supersede silent candidate");
    client_endpoint.wait_candidate_rebind_settled().await;

    let drain_deadline = Instant::now() + Duration::from_secs(4);
    while sockets_opened
        .load(Ordering::Acquire)
        .saturating_sub(sockets_closed.load(Ordering::Acquire))
        != 1
        && Instant::now() < drain_deadline
    {
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert_eq!(sockets_opened.load(Ordering::Acquire), 3);
    assert_eq!(sockets_closed.load(Ordering::Acquire), 2);

    drop(silent_sock);
    client_conn.close(0u32.into(), b"done");
    client_endpoint.close(0u32.into(), b"done");
    client_endpoint.wait_idle().await;
    drop((client_conn, client_endpoint));
    let close_deadline = Instant::now() + Duration::from_secs(2);
    while sockets_closed.load(Ordering::Acquire) < 3 && Instant::now() < close_deadline {
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(sockets_closed.load(Ordering::Acquire), 3);
    let _ = tokio::time::timeout(Duration::from_secs(2), server_task).await;
}

#[derive(Debug)]
struct FailingRecvCandidateSocket {
    inner: Arc<dyn AsyncUdpSocket>,
    fail_recv: Arc<AtomicBool>,
}

impl AsyncUdpSocket for FailingRecvCandidateSocket {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        Arc::clone(&self.inner).create_io_poller()
    }

    fn try_send(&self, transmit: &Transmit<'_>) -> io::Result<()> {
        self.inner.try_send(transmit)
    }

    fn poll_recv(
        &self,
        cx: &mut Context<'_>,
        buffers: &mut [IoSliceMut<'_>],
        meta: &mut [RecvMeta],
    ) -> Poll<io::Result<usize>> {
        if self.fail_recv.load(Ordering::Acquire) {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "simulated fatal candidate socket recv error",
            )));
        }
        self.inner.poll_recv(cx, buffers, meta)
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.inner.local_addr()
    }

    fn max_transmit_segments(&self) -> usize {
        self.inner.max_transmit_segments()
    }

    fn max_receive_segments(&self) -> usize {
        self.inner.max_receive_segments()
    }

    fn may_fragment(&self) -> bool {
        self.inner.may_fragment()
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn candidate_recv_error_settles_waiter_and_releases_candidate_socket_immediately() {
    let (server_cfg, client_cfg) = build_guarded_quic_pair_configs(Duration::from_millis(400));
    let s_sock = UdpSocket::bind("127.0.0.1:0").expect("bind s_sock");
    let addr1 = s_sock.local_addr().expect("addr1");
    let s_async: Arc<dyn AsyncUdpSocket> =
        quinn::Runtime::wrap_udp_socket(&quinn::TokioRuntime, s_sock).expect("wrap s_sock");
    let server_endpoint = quinn::Endpoint::new_with_abstract_socket(
        quinn::EndpointConfig::default(),
        Some(server_cfg),
        s_async,
        Arc::new(quinn::TokioRuntime),
    )
    .expect("server endpoint");
    let server_task = tokio::spawn(async move {
        let incoming = server_endpoint.accept().await.expect("accept incoming");
        let conn = incoming.await.expect("server handshake");
        let (mut send, mut recv) = conn.accept_bi().await.expect("accept echo stream");
        let data = recv.read_to_end(64).await.expect("read ping");
        send.write_all(&data).await.expect("write echo");
        send.finish().expect("finish echo");
        conn.closed().await;
    });

    let sockets_opened = Arc::new(AtomicUsize::new(0));
    let sockets_closed = Arc::new(AtomicUsize::new(0));

    let c_init = UdpSocket::bind("127.0.0.1:0").expect("bind c_init");
    let c_init_sock = TrackedUdpSocket::wrap(
        quinn::Runtime::wrap_udp_socket(&quinn::TokioRuntime, c_init).expect("wrap c_init"),
        &sockets_opened,
        &sockets_closed,
    );
    let client_endpoint = quinn::Endpoint::new_with_abstract_socket(
        quinn::EndpointConfig::default(),
        None,
        c_init_sock,
        Arc::new(quinn::TokioRuntime),
    )
    .expect("client endpoint");
    let client_conn = client_endpoint
        .connect_with(client_cfg, addr1, "localhost")
        .expect("connect_with")
        .await
        .expect("client handshake");

    // Stage a candidate socket whose `poll_recv` returns a non-soft `BrokenPipe` error.
    let c_cand = UdpSocket::bind("127.0.0.1:0").expect("bind c_cand");
    let cand_tracked = TrackedUdpSocket::wrap(
        quinn::Runtime::wrap_udp_socket(&quinn::TokioRuntime, c_cand).expect("wrap c_cand"),
        &sockets_opened,
        &sockets_closed,
    );
    let failing_cand: Arc<dyn AsyncUdpSocket> = Arc::new(FailingRecvCandidateSocket {
        inner: cand_tracked,
        fail_recv: Arc::new(AtomicBool::new(true)),
    });
    client_endpoint
        .begin_rebind_abstract(failing_cand)
        .expect("stage failing candidate");
    assert_eq!(sockets_opened.load(Ordering::Acquire), 2);

    // Must settle promptly (never deadlock waiting for 3*PTO or a dropped notification).
    tokio::time::timeout(
        Duration::from_secs(5),
        client_endpoint.wait_candidate_rebind_settled(),
    )
    .await
    .expect("wait_candidate_rebind_settled must not deadlock on candidate recv error");
    assert!(!client_endpoint.has_candidate_rebind_in_flight());

    // Connection must cancel the candidate generation and drop its Arc<dyn AsyncUdpSocket>.
    let release_deadline = Instant::now() + Duration::from_secs(5);
    while sockets_closed.load(Ordering::Acquire) < 1 && Instant::now() < release_deadline {
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(
        sockets_closed.load(Ordering::Acquire),
        1,
        "failed candidate socket must be dropped from both Endpoint and Connection"
    );

    // Primary active socket remains healthy and carries application traffic.
    let (mut send, mut recv) = client_conn.open_bi().await.expect("open echo stream");
    send.write_all(b"still-alive").await.expect("write ping");
    send.finish().expect("finish ping");
    let echo = recv.read_to_end(64).await.expect("read echo");
    assert_eq!(echo, b"still-alive");

    client_conn.close(0u32.into(), b"done");
    client_endpoint.close(0u32.into(), b"done");
    client_endpoint.wait_idle().await;
    drop((client_conn, client_endpoint));
    let _ = tokio::time::timeout(Duration::from_secs(2), server_task).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn hopping_controller_releases_initial_socket_under_cap_two_active_and_idle_and_skips_cap_one()
{
    verify_cap_two_completes_three_hops_and_returns_in_use_to_one(false).await;
    verify_cap_two_completes_three_hops_and_returns_in_use_to_one(true).await;
    verify_cap_one_skips_hop_dials_safely_while_initial_socket_serves().await;
    verify_cancelled_candidate_immediately_releases_back_to_in_use_one().await;
}
