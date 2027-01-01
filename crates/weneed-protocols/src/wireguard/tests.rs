// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use tokio::io::{AsyncReadExt, AsyncWriteExt};

use super::allowed_ips::WgCidr;
use super::crypto::{WgSecretKey, wireguard_account_id};
use super::device::{WgDevice, WgEndpointDeviceConfig, WgOuterTransport, WgPeerSpec};
use super::protocol::{
    AmneziaWireConfig, AntiReplayWindow, CpsToken, InclusiveRange, SignaturePacketSpec,
    in_memory_wg_channel_pair, seal_transport_packet,
};
use super::stack::{WgStackAcceptedReceivers, WgStackConfig};

fn v4_cidr(ip: &str, prefix: u8) -> (IpAddr, u8) {
    (IpAddr::V4(ip.parse::<Ipv4Addr>().expect("v4")), prefix)
}

fn v6_cidr(ip: &str, prefix: u8) -> (IpAddr, u8) {
    (IpAddr::V6(ip.parse::<Ipv6Addr>().expect("v6")), prefix)
}

fn make_peer_spec(
    remote_pk: [u8; 32],
    psk: [u8; 32],
    endpoint: Option<SocketAddr>,
    cidrs: Vec<(IpAddr, u8)>,
    name: &str,
) -> WgPeerSpec {
    WgPeerSpec {
        remote_public: remote_pk,
        preshared_key: psk,
        endpoint,
        allowed_ips: cidrs
            .into_iter()
            .map(|(ip, p)| WgCidr::from_ip_prefix(ip, p).expect("cidr"))
            .collect(),
        persistent_keepalive: InclusiveRange::single(0),
        reserved: [0, 0, 0],
        name: name.into(),
        account_id: wireguard_account_id(&remote_pk),
        enabled: true,
        not_before_unix_ms: None,
        expires_at_unix_ms: None,
    }
}

type InMemoryPair = (
    WgDevice,
    WgStackAcceptedReceivers,
    WgDevice,
    WgStackAcceptedReceivers,
    [u8; 32],
    [u8; 32],
);

#[allow(clippy::unused_async, reason = "test helper keeps uniform async call signature")]
async fn spawn_in_memory_pair(
    psk: [u8; 32],
    one_way_delay: Duration,
    a_accept_inbound: bool,
    b_accept_inbound: bool,
) -> InMemoryPair {
    in_memory_pair(psk, one_way_delay, a_accept_inbound, b_accept_inbound, None)
}

fn in_memory_pair(
    psk: [u8; 32],
    one_way_delay: Duration,
    a_accept_inbound: bool,
    b_accept_inbound: bool,
    tcp_probe: Option<super::tcp_probe::Probe>,
) -> InMemoryPair {
    let sk_a = WgSecretKey::generate().expect("sk_a");
    let pk_a = sk_a.public_key().expect("pk_a");
    let sk_b = WgSecretKey::generate().expect("sk_b");
    let pk_b = sk_b.public_key().expect("pk_b");

    let addr_a: SocketAddr = "127.0.0.1:41001".parse().expect("sa");
    let addr_b: SocketAddr = "127.0.0.1:41002".parse().expect("sb");
    let (io_a, io_b) = in_memory_wg_channel_pair(addr_a, addr_b, one_way_delay, 2048);

    let cfg_a = WgEndpointDeviceConfig {
        tag: "wg-a".into(),
        private_key: sk_a,
        stack: WgStackConfig {
            addresses: vec![v4_cidr("10.0.0.1", 24), v6_cidr("fd00::1", 64)],
            accept_inbound: a_accept_inbound,
            tcp_probe,
            ..WgStackConfig::default()
        },
        amnezia: AmneziaWireConfig::default(),
        peers: vec![make_peer_spec(
            pk_b,
            psk,
            Some(addr_b),
            vec![v4_cidr("10.0.0.2", 32), v6_cidr("fd00::2", 128)],
            "peer-b",
        )],
        pre_handshake_filter: None,
        ntp_clock: None,
    };
    let cfg_b = WgEndpointDeviceConfig {
        tag: "wg-b".into(),
        private_key: sk_b,
        stack: WgStackConfig {
            addresses: vec![v4_cidr("10.0.0.2", 24), v6_cidr("fd00::2", 64)],
            accept_inbound: b_accept_inbound,
            ..WgStackConfig::default()
        },
        amnezia: AmneziaWireConfig::default(),
        peers: vec![make_peer_spec(
            pk_a,
            psk,
            Some(addr_a),
            vec![v4_cidr("10.0.0.1", 32), v6_cidr("fd00::1", 128)],
            "peer-a",
        )],
        pre_handshake_filter: None,
        ntp_clock: None,
    };

    let (dev_a, acc_a) = WgDevice::spawn(cfg_a, WgOuterTransport::InMemory(io_a)).expect("dev_a");
    let (dev_b, acc_b) = WgDevice::spawn(cfg_b, WgOuterTransport::InMemory(io_b)).expect("dev_b");
    (dev_a, acc_a, dev_b, acc_b, pk_a, pk_b)
}

#[test]
fn anti_replay_window_bounds() {
    let mut win = AntiReplayWindow::new();
    for i in 0..3000u64 {
        assert!(win.accepts_before_auth(i));
        win.commit_after_auth(i);
        assert!(!win.accepts_before_auth(i));
    }
    assert!(!win.accepts_before_auth(500));
    assert!(win.accepts_before_auth(3005));
    assert!(win.accepts_before_auth(3004));
    win.commit_after_auth(5200);
    assert!(!win.accepts_before_auth(3005));
    assert!(win.accepts_before_auth(5199));
}

#[tokio::test]
async fn standard_wireguard_dual_end_tcp_udp_icmp_and_psk_over_in_memory_channel() {
    let psk = [0xABu8; 32];
    let (dev_a, _acc_a, dev_b, mut acc_b, _pk_a, _pk_b) =
        spawn_in_memory_pair(psk, Duration::ZERO, false, true).await;

    let server_task = tokio::spawn(async move {
        let mut accepted_tcp_v4 = false;
        let mut accepted_tcp_v6 = false;
        let mut accepted_udp_v4 = false;
        let mut accepted_udp_v6 = false;
        while !(accepted_tcp_v4 && accepted_tcp_v6 && accepted_udp_v4 && accepted_udp_v6) {
            tokio::select! {
                Some(flow) = acc_b.tcp.recv() => {
                    let mut io = flow.stream;
                    if flow.destination == "10.0.0.2:8080".parse::<SocketAddr>().unwrap() {
                        accepted_tcp_v4 = true;
                    } else if flow.destination == "[fd00::2]:9090".parse::<SocketAddr>().unwrap() {
                        accepted_tcp_v6 = true;
                    } else {
                        panic!("unexpected tcp destination: {}", flow.destination);
                    }
                    tokio::spawn(async move {
                        let mut buf = vec![0u8; 32768];
                        while let Ok(n) = io.read(&mut buf).await {
                            if n == 0 {
                                break;
                            }
                            if io.write_all(&buf[..n]).await.is_err() {
                                break;
                            }
                        }
                        let _ = io.shutdown().await;
                    });
                }
                Some(mut udp_flow) = acc_b.udp.recv() => {
                    if udp_flow.initial_destination == "10.0.0.2:5353".parse::<SocketAddr>().unwrap() {
                        accepted_udp_v4 = true;
                    } else if udp_flow.initial_destination == "[fd00::2]:5354".parse::<SocketAddr>().unwrap() {
                        accepted_udp_v6 = true;
                    } else {
                        panic!("unexpected udp dst: {}", udp_flow.initial_destination);
                    }
                    tokio::spawn(async move {
                        while let Some(dgram) = udp_flow.inbound_rx.recv().await {
                            let mut rep = b"pong:".to_vec();
                            rep.extend_from_slice(&dgram.payload);
                            let _ = udp_flow.send_reply(dgram.dst, dgram.src, rep).await;
                        }
                    });
                }
            }
        }
        acc_b
    });

    let rtt4 = dev_a
        .handle
        .stack
        .ping(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)), 77, 1, b"wg-ping-4".to_vec(), Duration::from_secs(5))
        .await
        .expect("icmpv4 ping");
    assert!(rtt4 < Duration::from_secs(2));

    let rtt6 = dev_a
        .handle
        .stack
        .ping(
            IpAddr::V6("fd00::2".parse().unwrap()),
            88,
            2,
            b"wg-ping-6".to_vec(),
            Duration::from_secs(5),
        )
        .await
        .expect("icmpv6 ping");
    assert!(rtt6 < Duration::from_secs(2));

    let mut tcp4 = dev_a
        .handle
        .stack
        .dial_tcp("10.0.0.2:8080".parse().unwrap(), Duration::from_secs(5))
        .await
        .expect("dial tcp4");
    let payload4: Vec<u8> = (0..131_072u32).map(|i| (i % 251) as u8).collect();
    tcp4.write_all(&payload4).await.expect("write tcp4");
    tcp4.shutdown().await.expect("shutdown tcp4");
    let mut got4 = Vec::new();
    tcp4.read_to_end(&mut got4).await.expect("read tcp4");
    assert_eq!(got4, payload4);

    let mut tcp6 = dev_a
        .handle
        .stack
        .dial_tcp("[fd00::2]:9090".parse().unwrap(), Duration::from_secs(5))
        .await
        .expect("dial tcp6");
    let payload6 = vec![0x5Au8; 32768];
    tcp6.write_all(&payload6).await.expect("write tcp6");
    tcp6.shutdown().await.expect("shutdown tcp6");
    let mut got6 = Vec::new();
    tcp6.read_to_end(&mut got6).await.expect("read tcp6");
    assert_eq!(got6, payload6);

    let mut udp = dev_a.handle.stack.open_udp().await.expect("open udp");
    udp.send_to(b"hello-v4".to_vec(), "10.0.0.2:5353".parse().unwrap())
        .await
        .expect("send udp4");
    let dg4 = tokio::time::timeout(Duration::from_secs(3), udp.recv_from())
        .await
        .expect("udp4 timeout")
        .expect("udp4 recv");
    assert_eq!(dg4.payload, b"pong:hello-v4");

    udp.send_to(b"hello-v6".to_vec(), "[fd00::2]:5354".parse().unwrap())
        .await
        .expect("send udp6");
    let dg6 = tokio::time::timeout(Duration::from_secs(3), udp.recv_from())
        .await
        .expect("udp6 timeout")
        .expect("udp6 recv");
    assert_eq!(dg6.payload, b"pong:hello-v6");

    let _acc_b = tokio::time::timeout(Duration::from_secs(3), server_task)
        .await
        .expect("server join timeout")
        .expect("server panic");
    assert!(dev_a.handle.counters().handshakes_completed >= 1);
    assert!(dev_b.handle.counters().handshakes_completed >= 1);

    dev_a.stop().await;
    dev_b.stop().await;
}

#[tokio::test]
async fn accept_inbound_false_drops_unsolicited_tcp_udp_icmp() {
    let (dev_a, mut acc_a, dev_b, _acc_b, _pk_a, _pk_b) =
        spawn_in_memory_pair([0u8; 32], Duration::ZERO, false, true).await;

    dev_a
        .handle
        .stack
        .ping(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)), 1, 1, b"init".to_vec(), Duration::from_secs(3))
        .await
        .expect("handshake ping");

    let tcp_res = dev_b
        .handle
        .stack
        .dial_tcp("10.0.0.1:2222".parse().unwrap(), Duration::from_millis(600))
        .await;
    assert!(tcp_res.is_err(), "acceptInbound: false must reject unsolicited TCP SYN");

    let ping_res = dev_b
        .handle
        .stack
        .ping(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)), 9, 1, b"probe".to_vec(), Duration::from_millis(400))
        .await;
    assert!(ping_res.is_err(), "acceptInbound: false must drop unsolicited ICMP Echo");

    let udp_b = dev_b.handle.stack.open_udp().await.expect("udp_b");
    udp_b
        .send_to(b"unsolicited-udp".to_vec(), "10.0.0.1:9999".parse().unwrap())
        .await
        .expect("send");
    tokio::time::sleep(Duration::from_millis(150)).await;
    assert!(acc_a.tcp.try_recv().is_err());
    assert!(acc_a.udp.try_recv().is_err());
    assert!(acc_a.icmp.try_recv().is_err());

    dev_a.stop().await;
    dev_b.stop().await;
}

#[tokio::test]
async fn cookie_challenge_under_load_and_cryptokey_spoofing_rejection() {
    let (dev_a, _acc_a, dev_b, _acc_b, _pk_a, _pk_b) =
        spawn_in_memory_pair([0u8; 32], Duration::ZERO, false, true).await;

    dev_b.handle.set_force_under_load(true).await;
    dev_a
        .handle
        .stack
        .ping(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)), 5, 1, b"cookie".to_vec(), Duration::from_secs(6))
        .await
        .expect("handshake succeeds via cookie reply + MAC2 retry");

    let ca = dev_a.handle.counters();
    let cb = dev_b.handle.counters();
    assert!(cb.cookie_challenges_sent >= 1);
    assert!(ca.cookie_replies_consumed >= 1);

    dev_a.stop().await;
    dev_b.stop().await;
}

#[tokio::test]
async fn cryptokey_routing_drops_spoofed_source_ip() {
    let sk_a = WgSecretKey::generate().expect("sk_a");
    let pk_a = sk_a.public_key().expect("pk_a");
    let sk_b = WgSecretKey::generate().expect("sk_b");
    let pk_b = sk_b.public_key().expect("pk_b");
    let addr_a: SocketAddr = "127.0.0.1:41101".parse().unwrap();
    let addr_b: SocketAddr = "127.0.0.1:41102".parse().unwrap();
    let (mut io_a, io_b) = in_memory_wg_channel_pair(addr_a, addr_b, Duration::ZERO, 256);

    let cfg_b = WgEndpointDeviceConfig {
        tag: "wg-b".into(),
        private_key: sk_b,
        stack: WgStackConfig {
            addresses: vec![v4_cidr("10.0.0.2", 24)],
            accept_inbound: true,
            ..WgStackConfig::default()
        },
        amnezia: AmneziaWireConfig::default(),
        peers: vec![make_peer_spec(pk_a, [0; 32], Some(addr_a), vec![v4_cidr("10.0.0.1", 32)], "a")],
        pre_handshake_filter: None,
        ntp_clock: None,
    };
    let (dev_b, mut acc_b) = WgDevice::spawn(cfg_b, WgOuterTransport::InMemory(io_b)).expect("dev_b");

    let mut proto_a = super::protocol::WgPeerProtocol::new(1, &sk_a, pk_b, [0; 32], [0; 3]).expect("proto");
    let tai = super::crypto::Tai64nClock::new();
    let amz = AmneziaWireConfig::default();
    let pkts = super::protocol::build_initiation_datagrams(&sk_a, &pk_a, &mut proto_a, 777, &tai, &amz).expect("init");
    for p in pkts {
        io_a.send_to(p).await.expect("send init");
    }
    let resp_wire = io_a.recv().await.expect("resp");
    let decoded = super::protocol::decode_outer_packet(&resp_wire.payload, &amz);
    let super::protocol::DecodedPacket::Response { wire_without_pad_and_trailer: resp_msg } = decoded else {
        panic!("expected Response");
    };
    let mut kp = super::protocol::consume_response_message(&sk_a, &resp_msg, &mut proto_a, &amz).expect("consume resp");

    let mut spoof_ip = vec![0u8; 40];
    spoof_ip[0] = 0x45;
    spoof_ip[2..4].copy_from_slice(&40u16.to_be_bytes());
    spoof_ip[9] = 6;
    spoof_ip[12..16].copy_from_slice(&[10, 99, 99, 99]);
    spoof_ip[16..20].copy_from_slice(&[10, 0, 0, 2]);
    let sealed = seal_transport_packet(&mut kp, [0; 3], 1488, &amz, &spoof_ip).expect("seal");
    io_a.send_to(sealed).await.expect("send spoof");

    tokio::time::sleep(Duration::from_millis(150)).await;
    assert!(dev_b.handle.counters().spoof_drops >= 1);
    assert!(acc_b.tcp.try_recv().is_err());

    dev_b.stop().await;
}

#[tokio::test]
async fn peer_disable_immediately_terminates_active_flows() {
    let (dev_a, _acc_a, dev_b, mut acc_b, pk_a, _pk_b) =
        spawn_in_memory_pair([0u8; 32], Duration::ZERO, false, true).await;

    let server_task = tokio::spawn(async move {
        let mut flow = acc_b.tcp.recv().await.expect("accepted");
        let mut buf = [0u8; 64];
        let n = flow.stream.read(&mut buf).await.expect("read");
        assert_eq!(&buf[..n], b"ping");
        flow.stream.read(&mut buf).await
    });

    let mut client = dev_a
        .handle
        .stack
        .dial_tcp("10.0.0.2:7070".parse().unwrap(), Duration::from_secs(3))
        .await
        .expect("dial");
    client.write_all(b"ping").await.expect("write");
    tokio::time::sleep(Duration::from_millis(100)).await;

    let acct_a = wireguard_account_id(&pk_a);
    assert!(dev_b.handle.set_peer_enabled(&acct_a, false).await.expect("disable"));

    let res = tokio::time::timeout(Duration::from_secs(2), server_task)
        .await
        .expect("revocation timeout")
        .expect("join");
    assert!(matches!(res, Ok(0) | Err(_)));

    dev_a.stop().await;
    dev_b.stop().await;
}

#[tokio::test(start_paused = true)]
async fn high_rtt_100ms_single_stream_window_exceeds_32kib_bottleneck() {
    // Both FIFO delay workers and the TCP engine use Tokio time. Paused
    // time advances only when runnable tasks have yielded, so host CPU
    // speed cannot silently become part of the configured link delay.
    let (flight, elapsed) = delayed_tcp_transfer().await;
    assert!(flight.peak > 32 * 1024, "32 KiB flight ceiling: {flight:?}");
    let mbps = f64::from(flight.sent) * 8.0 / elapsed.as_secs_f64() / 1_000_000.0;
    eprintln!("100 ms link on simulated clock: {mbps:.2} Mbps in {elapsed:?}, {flight:?}");
    assert!(
        mbps > 6.0,
        "virtual 100 ms link: {mbps:.2} Mbps in {elapsed:?}, {flight:?}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn high_rtt_real_clock_checks_delivery_and_negotiated_window() {
    let (flight, elapsed) = delayed_tcp_transfer().await;
    let mbps = f64::from(flight.sent) * 8.0 / elapsed.as_secs_f64() / 1_000_000.0;
    eprintln!("100 ms link on host clock: {mbps:.2} Mbps in {elapsed:?}, {flight:?}");
}

async fn delayed_tcp_transfer() -> (super::tcp_probe::Flight, Duration) {
    const BOUND: Duration = Duration::from_secs(90);
    let probe = super::tcp_probe::Probe::default();
    let (dev_a, _acc_a, dev_b, mut acc_b, _pk_a, _pk_b) = in_memory_pair(
        [0u8; 32],
        Duration::from_millis(50),
        false,
        true,
        Some(probe.clone()),
    );

    let payload: Vec<_> = (0_u8..=250).cycle().take(2 * 1024 * 1024).collect();
    let server = async {
        let mut flow = acc_b.tcp.recv().await.expect("accept");
        let mut received = 0usize;
        let mut buf = vec![0u8; 65_536];
        loop {
            let n = flow.stream.read(&mut buf).await.expect("read");
            if n == 0 {
                break;
            }
            assert!(
                payload[received..].starts_with(&buf[..n]),
                "corrupt data after {received} bytes"
            );
            received += n;
        }
        assert_eq!(received, payload.len());
        flow.stream.write_all(b"DONE").await.expect("ack");
        flow.stream.shutdown().await.expect("server shutdown");
    };

    let client = async {
        let warm = tokio::time::Instant::now();
        dev_a
            .handle
            .stack
            .ping(
                IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
                1,
                1,
                b"warm".to_vec(),
                BOUND,
            )
            .await
            .expect("warm ping");
        let warm_rtt = warm.elapsed();
        eprintln!("WireGuard warm ping including handshake: {warm_rtt:?}");

        let mut client = dev_a
            .handle
            .stack
            .dial_tcp("10.0.0.2:8888".parse().expect("tunnel target"), BOUND)
            .await
            .expect("dial");
        let started = tokio::time::Instant::now();
        client.write_all(&payload).await.expect("write");
        client.shutdown().await.expect("shutdown");
        let mut ack = Vec::new();
        client.read_to_end(&mut ack).await.expect("read ack");
        assert_eq!(ack, b"DONE");
        started.elapsed()
    };
    let result = tokio::time::timeout(BOUND, async { tokio::join!(client, server) }).await;
    dev_a.stop().await;
    dev_b.stop().await;
    let flight = probe.snapshot();
    let Ok((elapsed, ())) = result else {
        panic!("delayed transfer timed out: {flight:?}");
    };
    assert!(
        elapsed >= Duration::from_millis(100),
        "missing link delay: {elapsed:?}, {flight:?}"
    );
    flight.assert_complete(payload.len());
    (flight, elapsed)
}

async fn run_amnezia_profile_roundtrip(
    amz_a: AmneziaWireConfig,
    amz_b: AmneziaWireConfig,
    reserved_a: [u8; 3],
    reserved_b: [u8; 3],
) -> (Vec<Vec<u8>>, Vec<Vec<u8>>) {
    let sk_a = WgSecretKey::generate().expect("sk_a");
    let pk_a = sk_a.public_key().expect("pk_a");
    let sk_b = WgSecretKey::generate().expect("sk_b");
    let pk_b = sk_b.public_key().expect("pk_b");
    let addr_a: SocketAddr = "127.0.0.1:42001".parse().unwrap();
    let addr_b: SocketAddr = "127.0.0.1:42002".parse().unwrap();
    let (io_a, io_b) = in_memory_wg_channel_pair(addr_a, addr_b, Duration::ZERO, 256);
    let cap_a = io_a.captured_handle();
    let cap_b = io_b.captured_handle();

    let mut peer_b = make_peer_spec(
        pk_b,
        [0x55; 32],
        Some(addr_b),
        vec![v4_cidr("10.0.0.2", 32), v6_cidr("fd00::2", 128)],
        "b",
    );
    peer_b.reserved = reserved_a;
    let mut peer_a = make_peer_spec(
        pk_a,
        [0x55; 32],
        Some(addr_a),
        vec![v4_cidr("10.0.0.1", 32), v6_cidr("fd00::1", 128)],
        "a",
    );
    peer_a.reserved = reserved_b;

    let (dev_a, _acc_a) = WgDevice::spawn(
        WgEndpointDeviceConfig {
            tag: "wg-a".into(),
            private_key: sk_a,
            stack: WgStackConfig {
                addresses: vec![v4_cidr("10.0.0.1", 24), v6_cidr("fd00::1", 64)],
                accept_inbound: false,
                ..WgStackConfig::default()
            },
            amnezia: amz_a,
            peers: vec![peer_b],
            pre_handshake_filter: None,
            ntp_clock: None,
        },
        WgOuterTransport::InMemory(io_a),
    )
    .expect("dev_a");

    let (dev_b, mut acc_b) = WgDevice::spawn(
        WgEndpointDeviceConfig {
            tag: "wg-b".into(),
            private_key: sk_b,
            stack: WgStackConfig {
                addresses: vec![v4_cidr("10.0.0.2", 24), v6_cidr("fd00::2", 64)],
                accept_inbound: true,
                ..WgStackConfig::default()
            },
            amnezia: amz_b,
            peers: vec![peer_a],
            pre_handshake_filter: None,
            ntp_clock: None,
        },
        WgOuterTransport::InMemory(io_b),
    )
    .expect("dev_b");

    let srv = tokio::spawn(async move {
        let mut flow = acc_b.tcp.recv().await.expect("tcp accept");
        let mut buf = [0u8; 128];
        let n = flow.stream.read(&mut buf).await.expect("read");
        flow.stream.write_all(&buf[..n]).await.expect("write");
        let _ = flow.stream.shutdown().await;
        if let Some(mut u) = acc_b.udp.recv().await
            && let Some(d) = u.inbound_rx.recv().await
        {
            let _ = u.send_reply(d.dst, d.src, d.payload).await;
        }
    });

    dev_a
        .handle
        .stack
        .ping(
            IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
            11,
            1,
            b"amz".to_vec(),
            Duration::from_secs(5),
        )
        .await
        .expect("icmp");

    let mut tcp = dev_a
        .handle
        .stack
        .dial_tcp("10.0.0.2:7777".parse().unwrap(), Duration::from_secs(5))
        .await
        .expect("dial");
    tcp.write_all(b"amnezia-ok").await.expect("tcp write");
    tcp.shutdown().await.expect("shutdown");
    let mut got = Vec::new();
    tcp.read_to_end(&mut got).await.expect("tcp read");
    assert_eq!(got, b"amnezia-ok");

    let mut udp = dev_a.handle.stack.open_udp().await.expect("open udp");
    udp.send_to(b"udp-amz".to_vec(), "10.0.0.2:7778".parse().unwrap())
        .await
        .expect("udp send");
    let dg = tokio::time::timeout(Duration::from_secs(3), udp.recv_from())
        .await
        .expect("udp timeout")
        .expect("udp recv");
    assert_eq!(dg.payload, b"udp-amz");
    srv.await.expect("srv");

    let sent_a = cap_a.lock().await.iter().map(|d| d.payload.clone()).collect();
    let sent_b = cap_b.lock().await.iter().map(|d| d.payload.clone()).collect();
    dev_a.stop().await;
    dev_b.stop().await;
    (sent_a, sent_b)
}

#[tokio::test]
async fn warp_reserved_and_amnezia_v1_to_v31_coexistence() {
    // 1. Cloudflare WARP reserved [0xA1, 0xB2, 0xC3]
    let (sent_a, sent_b) = run_amnezia_profile_roundtrip(
        AmneziaWireConfig::default(),
        AmneziaWireConfig::default(),
        [0xA1, 0xB2, 0xC3],
        [0x0D, 0x0E, 0x0F],
    )
    .await;
    assert!(sent_a.iter().any(|p| p.len() == 148 && p[1..4] == [0xA1, 0xB2, 0xC3]));
    assert!(sent_a.iter().any(|p| p.len() >= 32 && p[0] == 4 && p[1..4] == [0xA1, 0xB2, 0xC3]));
    assert!(sent_b.iter().any(|p| p.len() == 92 && p[1..4] == [0x0D, 0x0E, 0x0F]));

    // 2. AmneziaWG v1.0-v3.1 combined full stack
    let amz_v31 = AmneziaWireConfig {
        junk_count: 3,
        junk_min_bytes: 24,
        junk_max_bytes: 40,
        s1_init_padding: 18,
        s2_response_padding: 14,
        s3_cookie_padding: 16,
        s4_transport_padding: 12,
        h1_init: InclusiveRange::range(100_000, 100_050),
        h2_response: InclusiveRange::range(200_000, 200_050),
        h3_cookie: InclusiveRange::range(300_000, 300_050),
        h4_transport: InclusiveRange::range(400_000, 400_050),
        signature_packets: vec![
            SignaturePacketSpec {
                tokens: vec![
                    CpsToken::StaticBytes(vec![0xDE, 0xAD]),
                    CpsToken::RandomBytes(6),
                    CpsToken::UnixTimestampBE,
                ],
            },
            SignaturePacketSpec {
                tokens: vec![CpsToken::RandomDigits(4), CpsToken::RandomChars(4)],
            },
        ],
        header_protection_key: Some([0x7Cu8; 32]),
        content_padding_bytes: Some(InclusiveRange::range(8, 24)),
        random_trailers: true,
        disable_cookies: true,
        ..AmneziaWireConfig::default()
    };
    let amz_b = amz_v31.clone();
    let (sent_awg, _) = run_amnezia_profile_roundtrip(amz_v31, amz_b, [0, 0, 0], [0, 0, 0]).await;
    assert_eq!(sent_awg[0].len(), 12);
    assert_eq!(&sent_awg[0][..2], &[0xDE, 0xAD]);
    assert_eq!(sent_awg[1].len(), 8);
    assert!(sent_awg[1][..4].iter().all(u8::is_ascii_digit));
    assert!(sent_awg[1][4..8].iter().all(u8::is_ascii_alphabetic));
    for j in &sent_awg[2..5] {
        assert!((24..=40).contains(&j.len()), "junk len out of range: {}", j.len());
    }

    // 3. WARP reserved + AWG client preamble coexistence
    let amz_warp_coex_a = AmneziaWireConfig {
        junk_count: 2,
        junk_min_bytes: 16,
        junk_max_bytes: 16,
        signature_packets: vec![SignaturePacketSpec {
            tokens: vec![CpsToken::StaticBytes(vec![0xAB, 0xCD, 0xEF])],
        }],
        content_padding_bytes: Some(InclusiveRange::single(16)),
        disable_cookies: true,
        ..AmneziaWireConfig::default()
    };
    let (sent_coex, _) = run_amnezia_profile_roundtrip(
        amz_warp_coex_a,
        AmneziaWireConfig::default(),
        [0x31, 0x32, 0x33],
        [0, 0, 0],
    )
    .await;
    assert_eq!(sent_coex[0], vec![0xAB, 0xCD, 0xEF]);
    assert_eq!(sent_coex[1].len(), 16);
    assert!(sent_coex.iter().any(|p| p.len() == 148 && p[1..4] == [0x31, 0x32, 0x33]));
}

#[tokio::test]
async fn pre_handshake_access_control_and_peer_expiry_gate() {
    let sk_a = WgSecretKey::generate().expect("sk_a");
    let pk_a = sk_a.public_key().expect("pk_a");
    let sk_b = WgSecretKey::generate().expect("sk_b");
    let pk_b = sk_b.public_key().expect("pk_b");
    let addr_a: SocketAddr = "127.0.0.1:42101".parse().unwrap();
    let addr_b: SocketAddr = "127.0.0.1:42102".parse().unwrap();
    let (io_a, io_b) = in_memory_wg_channel_pair(addr_a, addr_b, Duration::ZERO, 128);

    let (dev_a, _) = WgDevice::spawn(
        WgEndpointDeviceConfig {
            tag: "wg-a".into(),
            private_key: sk_a,
            stack: WgStackConfig {
                addresses: vec![v4_cidr("10.0.0.1", 24)],
                accept_inbound: false,
                ..WgStackConfig::default()
            },
            amnezia: AmneziaWireConfig::default(),
            peers: vec![make_peer_spec(pk_b, [0; 32], Some(addr_b), vec![v4_cidr("10.0.0.2", 32)], "b")],
            pre_handshake_filter: None,
            ntp_clock: None,
        },
        WgOuterTransport::InMemory(io_a),
    )
    .expect("dev_a");

    let mut expired_peer = make_peer_spec(pk_a, [0; 32], Some(addr_a), vec![v4_cidr("10.0.0.1", 32)], "a");
    let now_ms = i64::try_from(SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_millis()).unwrap();
    expired_peer.expires_at_unix_ms = Some(now_ms - 1000);

    let (dev_b, _) = WgDevice::spawn(
        WgEndpointDeviceConfig {
            tag: "wg-b".into(),
            private_key: sk_b,
            stack: WgStackConfig {
                addresses: vec![v4_cidr("10.0.0.2", 24)],
                accept_inbound: true,
                ..WgStackConfig::default()
            },
            amnezia: AmneziaWireConfig::default(),
            peers: vec![expired_peer],
            pre_handshake_filter: Some(Arc::new(|_idx, ip| ip != IpAddr::V4(Ipv4Addr::LOCALHOST))),
            ntp_clock: None,
        },
        WgOuterTransport::InMemory(io_b),
    )
    .expect("dev_b");

    let ping_res = dev_a
        .handle
        .stack
        .ping(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)), 1, 1, b"x".to_vec(), Duration::from_millis(500))
        .await;
    assert!(ping_res.is_err());
    assert!(dev_b.handle.counters().access_control_drops >= 1);

    dev_a.stop().await;
    dev_b.stop().await;
}

#[cfg(feature = "experimental-vless-raw-async")]
#[tokio::test]
async fn dynamic_live_peer_add_and_patch_resolve_domain_immediately_and_refresh_periodically() {
    use std::collections::HashMap;
    use std::sync::Mutex;
    use weneed_config_adapter::parse_native_config_json;
    use weneed_routing_core::{DomainName, Host, IpPrefix, ResolveError, ResolveQuery, Resolver};
    use weneed_platform_net::connection_budget::StreamBudget;
    use crate::server_resolution::ServerResolutionBackend;
    use crate::stats_hooks::DynStatsCollector;
    use crate::vless_raw_state::RawCounters;
    use crate::{PlatformNetwork, PolicyEnforcer};

    struct DynamicMapResolver(Arc<Mutex<HashMap<String, IpAddr>>>);
    impl Resolver for DynamicMapResolver {
        fn lookup(
            &self,
            domain: &DomainName,
            _query: ResolveQuery,
        ) -> Result<Vec<IpAddr>, ResolveError> {
            let guard = self.0.lock().unwrap();
            guard
                .get(domain.as_str())
                .copied()
                .map(|ip| vec![ip])
                .ok_or(ResolveError::EmptyResponse)
        }
    }

    async fn wait_peer_endpoint(
        rt: &Arc<super::endpoint_runtime::WireguardEndpointRuntime>,
        account_id: &str,
        expected: SocketAddr,
        timeout: Duration,
    ) {
        let deadline = tokio::time::Instant::now() + timeout;
        loop {
            let peers = rt.list_live_peers_for_test().await;
            if let Some(p) = peers.iter().find(|p| p.account_id.as_ref() == account_id)
                && p.endpoint == Some(expected)
            {
                return;
            }
            assert!(
                tokio::time::Instant::now() < deadline,
                "timed out waiting for peer {account_id} endpoint {expected}; got {peers:?}"
            );
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
    }

    let sk_local = WgSecretKey::generate().unwrap();
    let sk_p1 = WgSecretKey::generate().unwrap();
    let pk_p1 = sk_p1.public_key().unwrap();
    let sk_p2 = WgSecretKey::generate().unwrap();
    let pk_p2 = sk_p2.public_key().unwrap();
    let encode_b64 = |b: &[u8; 32]| <base64ct::Base64 as base64ct::Encoding>::encode_string(b);

    let cfg = serde_json::json!({
        "general": { "schema": { "major": 1, "minor": 0 } },
        "inbound": [{
            "tag": "s-in",
            "protocol": "socks",
            "listen": { "address": "127.0.0.1", "port": 18090 },
            "settings": { "udpRelay": false }
        }],
        "outbound": [{ "tag": "direct", "protocol": "direct" }],
        "endpoints": [{
            "tag": "wg-dyn",
            "type": "wireguard",
            "settings": {
                "privateKey": encode_b64(sk_local.as_bytes()),
                "address": ["10.99.0.1/24"],
                "endpointRefreshSecs": 1,
                "peers": [{
                    "name": "peer-ip",
                    "publicKey": encode_b64(&pk_p1),
                    "endpoint": { "address": "198.51.100.1", "port": 51820 },
                    "allowedIps": ["10.99.0.2/32"]
                }]
            }
        }],
        "route": { "final": "wg-dyn" }
    });
    let plan = parse_native_config_json(&cfg.to_string()).unwrap();
    let wg_plan = plan.endpoints()[0].wireguard().clone();
    let base_peer = wg_plan.settings.peers[0].clone();
    let initial_peer_account_id = base_peer.account_id.clone();

    let dns_map = Arc::new(Mutex::new(HashMap::from([
        (
            "peer-add.wg.test".to_owned(),
            IpAddr::V4(Ipv4Addr::new(198, 51, 100, 11)),
        ),
        (
            "peer-patch.wg.test".to_owned(),
            IpAddr::V4(Ipv4Addr::new(198, 51, 100, 33)),
        ),
    ])));
    let backend = ServerResolutionBackend::legacy(Arc::new(DynamicMapResolver(Arc::clone(&dns_map))));
    let ntp = Arc::new(weneed_platform_net::ntp_clock::NtpClock::new(false));
    let policy = Arc::new(PolicyEnforcer::new(plan.connection_policy().clone(), Arc::clone(&ntp)));
    let stats: DynStatsCollector = Arc::new(crate::stats_hooks::NoopStatsSink);
    let rt = Arc::new(super::endpoint_runtime::WireguardEndpointRuntime::new(
        wg_plan,
        PlatformNetwork::default(),
        #[cfg(target_os = "linux")]
        None,
        backend,
        policy,
        stats,
        ntp,
        StreamBudget::default(),
        Arc::new(RawCounters::default()),
    ));
    let parent_cancel = weneed_reality_server_flight::CancellationToken::new();
    rt.start(None, parent_cancel.clone()).await.unwrap();

    let mut added_peer = base_peer.clone();
    added_peer.account_id = Box::from("peer-add");
    added_peer.name = Box::from("peer-add");
    added_peer.public_key = pk_p2;
    added_peer.allowed_ips =
        Box::new([IpPrefix::new(IpAddr::V4(Ipv4Addr::new(10, 99, 0, 3)), 32).unwrap()]);
    if let Some(ep) = added_peer.endpoint.as_mut() {
        ep.address = Host::Domain(DomainName::new("peer-add.wg.test").unwrap());
        ep.port = 51821;
    }
    rt.add_live_peer(added_peer).await.expect("device added peer");
    wait_peer_endpoint(
        &rt,
        "peer-add",
        "198.51.100.11:51821".parse().unwrap(),
        Duration::from_millis(800),
    )
    .await;

    dns_map.lock().unwrap().insert(
        "peer-add.wg.test".to_owned(),
        IpAddr::V4(Ipv4Addr::new(198, 51, 100, 22)),
    );
    wait_peer_endpoint(
        &rt,
        "peer-add",
        "198.51.100.22:51821".parse().unwrap(),
        Duration::from_secs(3),
    )
    .await;

    let mut patched_peer = base_peer;
    if let Some(ep) = patched_peer.endpoint.as_mut() {
        ep.address = Host::Domain(DomainName::new("peer-patch.wg.test").unwrap());
        ep.port = 51822;
    }
    rt.patch_live_peer(&initial_peer_account_id, patched_peer, false)
        .await
        .expect("device patched peer");
    wait_peer_endpoint(
        &rt,
        &initial_peer_account_id,
        "198.51.100.33:51822".parse().unwrap(),
        Duration::from_millis(800),
    )
    .await;

    rt.stop_and_drain(Duration::from_secs(2)).await;
}

fn synthetic_wg_routing_snapshot() -> weneed_network_source::host_routes::HostRoutingSnapshot {
    use weneed_network_source::HostInterfaceKind;
    use weneed_network_source::host_routes::{
        HostInterfaceRouteInfo, HostPrefixAddress, HostRouteEntry, HostRoutingSnapshot,
    };
    let mk_iface = |index: u32,
                    ipv6_index: u32,
                    name: &str,
                    friendly: &str,
                    kind: HostInterfaceKind,
                    metric: u32,
                    addrs: &[(&str, u8)]| HostInterfaceRouteInfo {
        index,
        ipv6_index,
        name: name.to_owned(),
        friendly_name: Some(friendly.to_owned()),
        is_up: true,
        is_loopback: false,
        is_tunnel: false,
        kind,
        ipv4_metric: metric,
        ipv6_metric: metric,
        addresses: addrs
            .iter()
            .map(|(a, plen)| HostPrefixAddress {
                addr: a.parse().unwrap(),
                prefix_len: *plen,
            })
            .collect(),
    };
    HostRoutingSnapshot {
        routes_define_on_link: [false; 2],
        interfaces: vec![
            mk_iface(2, 2, "eth0", "Ethernet WAN", HostInterfaceKind::Ethernet, 10, &[("10.0.0.2", 24), ("fe80::10", 64)]),
            mk_iface(3, 3, "eth1", "Ethernet LAN", HostInterfaceKind::Ethernet, 40, &[("192.168.50.2", 24)]),
            mk_iface(4, 12, "wlan0", "Wi-Fi", HostInterfaceKind::Wifi, 25, &[("172.20.1.9", 24), ("fe80::20", 64)]),
        ],
        routes: vec![HostRouteEntry {
            destination: "0.0.0.0".parse().unwrap(),
            prefix_len: 0,
            interface_index: 2,
            interface_name: Some("eth0".to_owned()),
            metric: 10,
            is_on_link: false,
            is_default: true,
        }],
    }
}

#[test]
fn wireguard_network_selection_fallback_lpm_and_link_local_deterministic() {
    use weneed_network_source::host_routes::RouteSelectionPolicy;
    use weneed_platform_net::platform_network::resolve_udp_client_bind_from_snapshot;
    use weneed_routing_core::{HostNetworkType, NetworkSelectionPlan, NetworkSelectionStrategy};

    let snapshot = synthetic_wg_routing_snapshot();
    let policy = RouteSelectionPolicy::default();

    let fallback_plan = NetworkSelectionPlan {
        strategy: NetworkSelectionStrategy::Fallback,
        types: Some(Box::new([HostNetworkType::Cellular])),
        fallback_types: Some(Box::new([HostNetworkType::Wifi, HostNetworkType::Ethernet])),
        fallback_delay_ms: 250,
    };
    let resolved_fb = resolve_udp_client_bind_from_snapshot(
        &snapshot,
        Some(&fallback_plan),
        None,
        Some("198.51.100.1".parse().unwrap()),
        false,
        false,
        &policy,
        None,
    )
    .expect("fallback plan must pick wlan0");
    assert_eq!(resolved_fb.bind_interface.as_deref(), Some("wlan0"));
    assert_eq!(resolved_fb.source_ip, Some("172.20.1.9".parse().unwrap()));
    assert_eq!(resolved_fb.source_scope_id, None);

    let eth_plan = NetworkSelectionPlan {
        strategy: NetworkSelectionStrategy::Default,
        types: Some(Box::new([HostNetworkType::Ethernet])),
        fallback_types: None,
        fallback_delay_ms: 300,
    };
    let resolved_onlink = resolve_udp_client_bind_from_snapshot(
        &snapshot,
        Some(&eth_plan),
        None,
        Some("192.168.50.99".parse().unwrap()),
        false,
        false,
        &policy,
        None,
    )
    .expect("on-link peer must pick eth1");
    assert_eq!(resolved_onlink.bind_interface.as_deref(), Some("eth1"));
    assert_eq!(resolved_onlink.source_ip, Some("192.168.50.2".parse().unwrap()));

    let missing_plan = NetworkSelectionPlan {
        types: Some(Box::new([HostNetworkType::Cellular])),
        ..eth_plan.clone()
    };
    let err = resolve_udp_client_bind_from_snapshot(
        &snapshot,
        Some(&missing_plan),
        None,
        Some("198.51.100.1".parse().unwrap()),
        false,
        false,
        &policy,
        None,
    )
    .expect_err("missing networkSelection type must fail closed");
    assert_eq!(err.kind(), std::io::ErrorKind::AddrNotAvailable);

    let wifi_plan = NetworkSelectionPlan {
        types: Some(Box::new([HostNetworkType::Wifi])),
        ..eth_plan
    };
    let resolved_ll = resolve_udp_client_bind_from_snapshot(
        &snapshot,
        Some(&wifi_plan),
        None,
        Some("fe80::99".parse().unwrap()),
        true,
        false,
        &policy,
        None,
    )
    .expect("IPv6 link-local peer must pick wlan0");
    assert_eq!(resolved_ll.bind_interface.as_deref(), Some("wlan0"));
    assert_eq!(resolved_ll.source_ip, Some("fe80::20".parse().unwrap()));
    assert_eq!(resolved_ll.source_scope_id, Some(12));
}

#[cfg(feature = "experimental-vless-raw-async")]
fn make_wg_network_selection_runtime(
    selected_kind: &str,
) -> Arc<super::endpoint_runtime::WireguardEndpointRuntime> {
    use weneed_config_adapter::parse_native_config_json;
    use weneed_platform_net::connection_budget::StreamBudget;
    use crate::server_resolution::ServerResolutionBackend;
    use crate::stats_hooks::DynStatsCollector;
    use crate::vless_raw_state::RawCounters;
    use crate::{PlatformNetwork, PolicyEnforcer};

    let sk_local = WgSecretKey::generate().unwrap();
    let sk_peer = WgSecretKey::generate().unwrap();
    let pk_peer = sk_peer.public_key().unwrap();
    let encode_b64 = |b: &[u8; 32]| <base64ct::Base64 as base64ct::Encoding>::encode_string(b);
    let cfg = serde_json::json!({
        "general": { "schema": { "major": 1, "minor": 0 } },
        "inbound": [{
            "tag": "s-in",
            "protocol": "socks",
            "listen": { "address": "127.0.0.1", "port": 18091 },
            "settings": { "udpRelay": false }
        }],
        "outbound": [{ "tag": "direct", "protocol": "direct" }],
        "endpoints": [{
            "tag": "wg-ns-test",
            "type": "wireguard",
            "dial": {
                "ipStrategy": "ipv4Only",
                "networkSelection": {
                    "strategy": "default",
                    "types": [selected_kind]
                }
            },
            "settings": {
                "privateKey": encode_b64(sk_local.as_bytes()),
                "address": ["10.98.0.1/24"],
                "peers": [{
                    "name": "peer-remote",
                    "publicKey": encode_b64(&pk_peer),
                    "endpoint": { "address": "198.51.100.1", "port": 51820 },
                    "allowedIps": ["10.98.0.2/32"]
                }]
            }
        }],
        "route": { "final": "wg-ns-test" }
    });
    let plan = parse_native_config_json(&cfg.to_string()).unwrap();
    let wg_plan = plan.endpoints()[0].wireguard().clone();
    let ntp = Arc::new(weneed_platform_net::ntp_clock::NtpClock::new(false));
    let policy = Arc::new(PolicyEnforcer::new(
        plan.connection_policy().clone(),
        Arc::clone(&ntp),
    ));
    let stats: DynStatsCollector = Arc::new(crate::stats_hooks::NoopStatsSink);
    let backend = ServerResolutionBackend::configured(Arc::new(std::sync::OnceLock::new()));
    Arc::new(super::endpoint_runtime::WireguardEndpointRuntime::new(
        wg_plan,
        PlatformNetwork::default(),
        #[cfg(target_os = "linux")]
        None,
        backend,
        policy,
        stats,
        ntp,
        StreamBudget::default(),
        Arc::new(RawCounters::default()),
    ))
}

#[cfg(feature = "experimental-vless-raw-async")]
#[tokio::test]
async fn wireguard_client_network_selection_binds_matching_host_interface_and_fails_closed() {
    use weneed_network_source::HostInterfaceKind;

    let kind_str = |k: HostInterfaceKind| match k {
        HostInterfaceKind::Wifi => "wifi",
        HostInterfaceKind::Cellular => "cellular",
        HostInterfaceKind::Ethernet => "ethernet",
        HostInterfaceKind::Other => "other",
    };
    let snapshot = weneed_network_source::host_routes::query_host_routing_snapshot()
        .expect("host routing snapshot should succeed");
    let mut active_v4_by_kind: std::collections::BTreeMap<&'static str, Vec<IpAddr>> =
        std::collections::BTreeMap::new();
    for iface in &snapshot.interfaces {
        if !iface.is_up || iface.is_loopback || iface.is_tunnel {
            continue;
        }
        let v4s: Vec<IpAddr> = iface
            .addresses
            .iter()
            .map(|a| a.addr.to_canonical())
            .filter(|ip| ip.is_ipv4() && !ip.is_loopback() && !ip.is_unspecified())
            .collect();
        if !v4s.is_empty() {
            active_v4_by_kind
                .entry(kind_str(iface.kind))
                .or_default()
                .extend(v4s);
        }
    }

    if let Some((&active_kind, expected_ips)) = active_v4_by_kind.iter().next() {
        let rt = make_wg_network_selection_runtime(active_kind);
        let cancel = weneed_reality_server_flight::CancellationToken::new();
        rt.start(None, cancel)
            .await
            .expect("WireGuard start with matching networkSelection kind must succeed");
        let bound = rt.bound_outer_addrs_for_test();
        assert!(!bound.is_empty(), "WireGuard runtime must record bound outer socket address");
        let bound_ip = bound[0].ip().to_canonical();
        assert!(!bound_ip.is_unspecified(), "must bind concrete source IP, got {bound_ip}");
        assert!(
            expected_ips.contains(&bound_ip),
            "bound IP {bound_ip} must belong to active `{active_kind}` adapters ({expected_ips:?})"
        );
        rt.stop_and_drain(Duration::from_secs(2)).await;
    }

    if let Some(&missing_kind) = ["cellular", "wifi", "ethernet", "other"]
        .iter()
        .find(|&&k| !active_v4_by_kind.contains_key(k))
    {
        let rt = make_wg_network_selection_runtime(missing_kind);
        let cancel = weneed_reality_server_flight::CancellationToken::new();
        let err = rt
            .start(None, cancel)
            .await
            .expect_err("WireGuard start with unavailable networkSelection kind must fail closed");
        assert_eq!(err.kind(), std::io::ErrorKind::AddrNotAvailable);
    }
}

#[tokio::test]
#[allow(
    clippy::too_many_lines,
    reason = "end-to-end WireGuard NTP clock admission and periodic session eviction test"
)]
async fn wireguard_device_ntp_clock_controls_handshake_admission_and_live_peer_eviction() {
    let sk_a = WgSecretKey::generate().expect("sk_a");
    let pk_a = sk_a.public_key().expect("pk_a");
    let sk_b = WgSecretKey::generate().expect("sk_b");
    let pk_b = sk_b.public_key().expect("pk_b");
    let addr_a: SocketAddr = "127.0.0.1:42301".parse().unwrap();
    let addr_b: SocketAddr = "127.0.0.1:42302".parse().unwrap();
    let (io_a, io_b) = in_memory_wg_channel_pair(addr_a, addr_b, Duration::ZERO, 128);

    let now_ms = weneed_platform_net::ntp_clock::system_now_unix_ms();
    // Peer A is only valid during [now + 100s, now + 200s] — NOT active at unshifted host wall clock!
    let mut peer_a_on_b = make_peer_spec(
        pk_a,
        [0; 32],
        Some(addr_a),
        vec![v4_cidr("10.0.9.1", 32)],
        "ntp-peer",
    );
    peer_a_on_b.not_before_unix_ms = Some(now_ms + 100_000);
    peer_a_on_b.expires_at_unix_ms = Some(now_ms + 200_000);

    let ntp_b = Arc::new(weneed_platform_net::ntp_clock::NtpClock::new(true));

    let (dev_a, _) = WgDevice::spawn(
        WgEndpointDeviceConfig {
            tag: "wg-ntp-a".into(),
            private_key: sk_a,
            stack: WgStackConfig {
                addresses: vec![v4_cidr("10.0.9.1", 24)],
                accept_inbound: false,
                ..WgStackConfig::default()
            },
            amnezia: AmneziaWireConfig::default(),
            peers: vec![make_peer_spec(
                pk_b,
                [0; 32],
                Some(addr_b),
                vec![v4_cidr("10.0.9.2", 32)],
                "server",
            )],
            pre_handshake_filter: None,
            ntp_clock: None,
        },
        WgOuterTransport::InMemory(io_a),
    )
    .expect("dev_a");

    let (dev_b, _) = WgDevice::spawn(
        WgEndpointDeviceConfig {
            tag: "wg-ntp-b".into(),
            private_key: sk_b,
            stack: WgStackConfig {
                addresses: vec![v4_cidr("10.0.9.2", 24)],
                accept_inbound: true,
                ..WgStackConfig::default()
            },
            amnezia: AmneziaWireConfig::default(),
            peers: vec![peer_a_on_b],
            pre_handshake_filter: None,
            ntp_clock: Some(Arc::clone(&ntp_b)),
        },
        WgOuterTransport::InMemory(io_b),
    )
    .expect("dev_b");

    // Negative: before notBefore (offset = 0), handshake MUST be dropped as inactive.
    let ping_before = dev_a
        .handle
        .stack
        .ping(
            IpAddr::V4(Ipv4Addr::new(10, 0, 9, 2)),
            1,
            1,
            b"before".to_vec(),
            Duration::from_millis(400),
        )
        .await;
    assert!(ping_before.is_err());
    assert!(
        dev_b.handle.counters().inactive_peer_drops >= 1,
        "peer before notBefore must be rejected"
    );

    // Positive: shift NTP clock into [notBefore, expiresAt] (+150s) -> handshake succeeds & session becomes active!
    ntp_b.apply_sample(150_000, now_ms, 2);
    dev_a.handle.initiate_handshakes().await;
    let mut active_seen = false;
    let handshake_deadline = Instant::now() + Duration::from_secs(3);
    while Instant::now() < handshake_deadline {
        if dev_b
            .handle
            .list_peers()
            .await
            .iter()
            .any(|p| p.name.as_ref() == "ntp-peer" && p.has_active_session)
        {
            active_seen = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(
        active_seen,
        "shifting NtpClock inside [notBefore, expiresAt] must admit Noise handshake"
    );
    let ping_inside = dev_a
        .handle
        .stack
        .ping(
            IpAddr::V4(Ipv4Addr::new(10, 0, 9, 2)),
            1,
            2,
            b"inside".to_vec(),
            Duration::from_secs(2),
        )
        .await;
    assert!(
        ping_inside.is_ok(),
        "data ping must succeed once NTP clock admits peer: {ping_inside:?}"
    );

    // Live eviction: shift NTP clock past expiresAt (+250s) -> periodic timer MUST revoke active Noise session!
    ntp_b.apply_sample(250_000, now_ms, 2);
    let mut revoked = false;
    let deadline = Instant::now() + Duration::from_secs(3);
    while Instant::now() < deadline {
        let peers = dev_b.handle.list_peers().await;
        if peers
            .iter()
            .any(|p| p.name.as_ref() == "ntp-peer" && !p.has_active_session)
        {
            revoked = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(
        revoked,
        "shifting NtpClock past expiresAt must trigger periodic WireGuard session eviction"
    );

    dev_a.stop().await;
    dev_b.stop().await;
}

#[cfg(feature = "experimental-vless-raw-async")]
fn make_wg_runtime_with_dial(
    dial: &serde_json::Value,
    log_runtime: Option<Arc<weneed_platform_net::LogRuntime>>,
) -> Arc<super::endpoint_runtime::WireguardEndpointRuntime> {
    use weneed_config_adapter::parse_native_config_json;

    let sk_local = WgSecretKey::generate().unwrap();
    let sk_peer = WgSecretKey::generate().unwrap();
    let pk_peer = sk_peer.public_key().unwrap();
    let encode_b64 = |b: &[u8; 32]| <base64ct::Base64 as base64ct::Encoding>::encode_string(b);
    let cfg = serde_json::json!({
        "general": { "schema": { "major": 1, "minor": 0 } },
        "inbound": [{
            "tag": "s-in",
            "protocol": "socks",
            "listen": { "address": "127.0.0.1", "port": 18092 },
            "settings": { "udpRelay": false }
        }],
        "outbound": [{ "tag": "direct", "protocol": "direct" }],
        "endpoints": [{
            "tag": "wg-g21-test",
            "type": "wireguard",
            "dial": dial,
            "settings": {
                "privateKey": encode_b64(sk_local.as_bytes()),
                "address": ["10.99.0.1/24"],
                "peers": [{
                    "name": "peer-v4-only",
                    "publicKey": encode_b64(&pk_peer),
                    "endpoint": { "address": "198.51.100.10", "port": 51820 },
                    "allowedIps": ["10.99.0.2/32"]
                }]
            }
        }],
        "route": { "final": "wg-g21-test" }
    });
    let plan = parse_native_config_json(&cfg.to_string()).expect("valid native WG config");
    let wg_plan = plan.endpoints()[0].wireguard().clone();
    let ntp = Arc::new(weneed_platform_net::ntp_clock::NtpClock::new(false));
    let policy = Arc::new(crate::PolicyEnforcer::new(
        plan.connection_policy().clone(),
        Arc::clone(&ntp),
    ));
    let stats: crate::stats_hooks::DynStatsCollector =
        Arc::new(crate::stats_hooks::NoopStatsSink);
    let backend = crate::server_resolution::ServerResolutionBackend::configured(Arc::new(
        std::sync::OnceLock::new(),
    ));
    let mut platform = crate::PlatformNetwork::default();
    if let Some(log) = log_runtime {
        platform = platform.with_log_runtime(Some(log));
    }
    Arc::new(super::endpoint_runtime::WireguardEndpointRuntime::new(
        wg_plan,
        platform,
        #[cfg(target_os = "linux")]
        None,
        backend,
        policy,
        stats,
        ntp,
        weneed_platform_net::connection_budget::StreamBudget::default(),
        Arc::new(crate::vless_raw_state::RawCounters::default()),
    ))
}

#[cfg(feature = "experimental-vless-raw-async")]
#[test]
fn wireguard_bind_address6_cidr_enables_ipv6_outer_socket_and_peer_resolution() {
    // Positive: IPv6 CIDR (< /128) with IPv4-only tunnel & IPv4-only peer still requires IPv6 outer socket & resolution.
    let rt_cidr = make_wg_runtime_with_dial(
        &serde_json::json!({ "bindAddress6": "fd00:1234::/64" }),
        None,
    );
    assert!(
        rt_cidr.plan_for_test().dial.bind_sources.ipv6.is_none(),
        "/64 CIDR must leave fixed bind_sources.ipv6 as None"
    );
    assert!(
        rt_cidr.plan_for_test().dial.options.bind_v6.is_some(),
        "/64 CIDR must populate dial.options.bind_v6"
    );
    assert!(
        rt_cidr.needs_ipv6_outer_socket(),
        "bindAddress6 CIDR < /128 must trigger IPv6 outer socket creation"
    );
    assert!(
        rt_cidr.allows_ipv6_peer_resolution(),
        "bindAddress6 CIDR < /128 must allow IPv6 peer DNS resolution"
    );
    assert!(
        rt_cidr
            .effective_dial_platform()
            .outbound_dial()
            .is_some_and(|d| d.bind_v6.is_some()),
        "effective_dial_platform must preserve bind_v6 CIDR"
    );

    // Negative 1: IPv4-only config without bindAddress6 does NOT request IPv6 outer socket.
    let rt_v4_only = make_wg_runtime_with_dial(&serde_json::json!({}), None);
    assert!(!rt_v4_only.needs_ipv6_outer_socket());
    assert!(!rt_v4_only.allows_ipv6_peer_resolution());

    // Negative 2: explicit ipStrategy=ipv4Only overrides bindAddress6 for socket/resolution gating.
    let rt_v4_strategy = make_wg_runtime_with_dial(
        &serde_json::json!({
            "bindAddress6": "fd00:1234::/64",
            "ipStrategy": "ipv4Only"
        }),
        None,
    );
    assert!(!rt_v4_strategy.needs_ipv6_outer_socket());
    assert!(!rt_v4_strategy.allows_ipv6_peer_resolution());
}

#[cfg(feature = "experimental-vless-raw-async")]
#[test]
fn wireguard_override_android_vpn_emits_runtime_warn_when_inactive() {
    use std::time::{SystemTime, UNIX_EPOCH};
    use weneed_config_adapter::load_core_config_json_at;
    use weneed_platform_net::LogRuntime;

    let uniq = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let temp_root = std::env::temp_dir().join(format!("weneed-wg-g21-warn-{uniq}"));
    let log_cfg = serde_json::json!({
        "general": {
            "schema": { "major": 1, "minor": 0 },
            "log": {
                "runtime": {
                    "level": "warn",
                    "outputs": [{ "type": "file", "path": "wg-warn.log", "format": "text" }]
                }
            }
        },
        "inbound": [{
            "tag": "s",
            "protocol": "socks",
            "listen": { "address": "127.0.0.1", "port": 10921 }
        }],
        "outbound": [{ "tag": "d", "protocol": "direct" }],
        "route": { "final": "d" }
    });
    let plan = load_core_config_json_at(&log_cfg.to_string(), &temp_root).unwrap();
    let log_rt = Arc::new(LogRuntime::new_prepared(plan.log()));
    log_rt.activate().unwrap();

    // Positive 1: overrideAndroidVpn=true on non-Android MUST emit a real WARN log.
    let rt_non_android = make_wg_runtime_with_dial(
        &serde_json::json!({
            "overrideAndroidVpn": true,
            "autoDetectInterface": true
        }),
        Some(Arc::clone(&log_rt)),
    );
    assert!(rt_non_android.maybe_warn_override_android_vpn_for_target(false));

    // Positive 2: overrideAndroidVpn=true on Android without autoDetectInterface MUST emit WARN.
    let rt_android_no_detect = make_wg_runtime_with_dial(
        &serde_json::json!({
            "overrideAndroidVpn": true,
            "autoDetectInterface": false
        }),
        Some(Arc::clone(&log_rt)),
    );
    assert!(rt_android_no_detect.maybe_warn_override_android_vpn_for_target(true));

    // Negative 1: overrideAndroidVpn=true on Android WITH autoDetectInterface does NOT warn.
    assert!(!rt_non_android.maybe_warn_override_android_vpn_for_target(true));

    // Negative 2: overrideAndroidVpn omitted/false never warns.
    let rt_disabled = make_wg_runtime_with_dial(&serde_json::json!({}), Some(Arc::clone(&log_rt)));
    assert!(!rt_disabled.maybe_warn_override_android_vpn_for_target(false));
    assert!(!rt_disabled.maybe_warn_override_android_vpn_for_target(true));

    drop(rt_non_android);
    drop(rt_android_no_detect);
    drop(rt_disabled);
    drop(log_rt);

    let log_text = std::fs::read_to_string(temp_root.join("wg-warn.log"))
        .expect("runtime warn log file should be written");
    let lines: Vec<&str> = log_text.lines().filter(|l| !l.trim().is_empty()).collect();
    assert_eq!(
        lines.len(),
        2,
        "expected exactly 2 WARN lines, got: {lines:?}"
    );
    assert!(
        lines[0].contains("WARN")
            && lines[0].contains("overrideAndroidVpn")
            && lines[0].contains("outside Android"),
        "unexpected non-Android WARN line: {}",
        lines[0]
    );
    assert!(
        lines[1].contains("WARN")
            && lines[1].contains("overrideAndroidVpn")
            && lines[1].contains("without active autoDetectInterface"),
        "unexpected Android-without-autoDetect WARN line: {}",
        lines[1]
    );

    let _ = std::fs::remove_dir_all(&temp_root);
}

#[tokio::test]
async fn dual_stack_v6_socket_sends_ipv4_peer_and_v6only_never_selected() {
    use super::device::{WgSocketMeta, select_outbound_socket};

    // Unit check: `dualStack: false` (`IPV6_V6ONLY`) `[::]` socket is NEVER selected for IPv4
    // even when `sticky_socket_idx` points at it (peer roamed from IPv6 -> IPv4).
    let v6_only = WgSocketMeta {
        local_addr: Some("[::]:51820".parse().unwrap()),
        dual_stack: false,
    };
    let v6_dual = WgSocketMeta {
        local_addr: Some("[::]:51820".parse().unwrap()),
        dual_stack: true,
    };
    let v4_sock = WgSocketMeta {
        local_addr: Some("0.0.0.0:51821".parse().unwrap()),
        dual_stack: false,
    };
    let v4_peer: SocketAddr = "198.51.100.5:51820".parse().unwrap();
    let v6_peer: SocketAddr = "[2001:db8::5]:51820".parse().unwrap();

    assert!(
        !v6_only.can_send_to(false),
        "IPV6_V6ONLY socket must report can_send_to(ipv4) == false"
    );
    assert!(
        v6_dual.can_send_to(false),
        "dual-stack [::] socket must report can_send_to(ipv4) == true"
    );
    assert_eq!(
        select_outbound_socket(&[v6_only, v4_sock], Some(0), v4_peer),
        1,
        "roaming from IPv6 to IPv4 must leave IPV6_V6ONLY sticky socket 0 and pick IPv4 socket 1"
    );
    assert_eq!(
        select_outbound_socket(&[v6_dual, v4_sock], Some(0), v4_peer),
        0,
        "dual-stack [::] sticky socket 0 may remain sticky for IPv4 peer"
    );
    assert_eq!(
        select_outbound_socket(&[v6_only, v4_sock], Some(1), v6_peer),
        0,
        "IPv6 peer must pick IPv6 socket 0"
    );

    // Real UDP E2E check: Device A binds ONLY a dual-stack AF_INET6 `[::]:0` socket and dials
    // Device B on real IPv4 `127.0.0.1:<port>`. Without IPv4-mapped IPv6 conversion on `send_to`,
    // the OS drops the send. With conversion the handshake and ICMPv4 ping succeed.
    let sock_a_raw = socket2::Socket::new(
        socket2::Domain::IPV6,
        socket2::Type::DGRAM,
        Some(socket2::Protocol::UDP),
    )
    .expect("create v6 udp socket");
    sock_a_raw.set_only_v6(false).expect("enable dual-stack");
    sock_a_raw
        .bind(&socket2::SockAddr::from(SocketAddr::new(
            IpAddr::V6(Ipv6Addr::UNSPECIFIED),
            0,
        )))
        .expect("bind [::]:0");
    sock_a_raw.set_nonblocking(true).expect("nonblocking");
    let sock_a = Arc::new(
        tokio::net::UdpSocket::from_std(std::net::UdpSocket::from(sock_a_raw))
            .expect("tokio udp a"),
    );

    let sock_b = Arc::new(
        tokio::net::UdpSocket::bind("127.0.0.1:0")
            .await
            .expect("bind v4 b"),
    );
    let addr_b = sock_b.local_addr().expect("addr b");
    assert!(addr_b.is_ipv4());

    let sk_a = WgSecretKey::generate().expect("sk_a");
    let pk_a = sk_a.public_key().expect("pk_a");
    let sk_b = WgSecretKey::generate().expect("sk_b");
    let pk_b = sk_b.public_key().expect("pk_b");

    let cfg_a = WgEndpointDeviceConfig {
        tag: "wg-a06-a".into(),
        private_key: sk_a,
        stack: WgStackConfig {
            addresses: vec![v4_cidr("10.88.0.1", 24)],
            accept_inbound: false,
            ..WgStackConfig::default()
        },
        amnezia: AmneziaWireConfig::default(),
        peers: vec![make_peer_spec(
            pk_b,
            [0; 32],
            Some(addr_b),
            vec![v4_cidr("10.88.0.2", 32)],
            "peer-b",
        )],
        pre_handshake_filter: None,
        ntp_clock: None,
    };
    let cfg_b = WgEndpointDeviceConfig {
        tag: "wg-a06-b".into(),
        private_key: sk_b,
        stack: WgStackConfig {
            addresses: vec![v4_cidr("10.88.0.2", 24)],
            accept_inbound: true,
            ..WgStackConfig::default()
        },
        amnezia: AmneziaWireConfig::default(),
        peers: vec![make_peer_spec(
            pk_a,
            [0; 32],
            None,
            vec![v4_cidr("10.88.0.1", 32)],
            "peer-a",
        )],
        pre_handshake_filter: None,
        ntp_clock: None,
    };

    let (dev_a, _acc_a) = WgDevice::spawn(
        cfg_a,
        WgOuterTransport::UdpSocketsWithMeta(vec![(sock_a, true)]),
    )
    .expect("spawn dev_a");
    let (dev_b, _acc_b) = WgDevice::spawn(
        cfg_b,
        WgOuterTransport::UdpSocketsWithMeta(vec![(sock_b, false)]),
    )
    .expect("spawn dev_b");

    let rtt = dev_a
        .handle
        .stack
        .ping(
            IpAddr::V4(Ipv4Addr::new(10, 88, 0, 2)),
            0x06A0,
            1,
            b"dual-stack-v4-mapped".to_vec(),
            Duration::from_secs(4),
        )
        .await
        .expect("dual-stack [::] socket must reach IPv4 peer via IPv4-mapped IPv6");
    assert!(rtt < Duration::from_secs(3));

    dev_a.stop().await;
    dev_b.stop().await;
}

#[tokio::test]
async fn handshake_timeout_signals_endpoint_refresh_when_interval_zero() {
    let sk_a = WgSecretKey::generate().expect("sk_a");
    let sk_b = WgSecretKey::generate().expect("sk_b");
    let pk_b = sk_b.public_key().expect("pk_b");

    let (out_tx, mut out_rx) = tokio::sync::mpsc::channel(32);
    let (_in_tx, in_rx) = tokio::sync::mpsc::channel(32);
    let drain = tokio::spawn(async move {
        while out_rx.recv().await.is_some() {}
    });

    let cfg_a = WgEndpointDeviceConfig {
        tag: "wg-b32-refresh".into(),
        private_key: sk_a,
        stack: WgStackConfig {
            addresses: vec![v4_cidr("10.77.0.1", 24)],
            accept_inbound: false,
            ..WgStackConfig::default()
        },
        amnezia: AmneziaWireConfig::default(),
        peers: vec![make_peer_spec(
            pk_b,
            [0; 32],
            Some("127.0.0.1:49999".parse().unwrap()),
            vec![v4_cidr("10.77.0.2", 32)],
            "peer-unresponsive",
        )],
        pre_handshake_filter: None,
        ntp_clock: None,
    };

    let notify = Arc::new(tokio::sync::Notify::new());
    let notified_fut = notify.notified();
    tokio::pin!(notified_fut);

    let (dev_a, _acc_a) = WgDevice::spawn_with_runtime_options(
        cfg_a,
        WgOuterTransport::Channel {
            outbound_tx: out_tx,
            inbound_rx: in_rx,
            socket_local_addrs: vec![Some("127.0.0.1:0".parse().unwrap())],
        },
        1,
        None,
        Some(Arc::clone(&notify)),
    )
    .expect("spawn dev_a");

    // Trigger handshake initiation toward unresponsive peer.
    let _ = dev_a
        .handle
        .stack
        .ping(
            IpAddr::V4(Ipv4Addr::new(10, 77, 0, 2)),
            1,
            1,
            b"trigger".to_vec(),
            Duration::from_millis(100),
        )
        .await;

    // REKEY_TIMEOUT is 5s + jitter up to 333ms + 250ms tick -> wait up to 8s.
    tokio::time::timeout(Duration::from_secs(8), &mut notified_fut)
        .await
        .expect("handshake timeout must signal endpoint_refresh_notify");

    dev_a.stop().await;
    drain.abort();
}

#[allow(
    clippy::too_many_lines,
    reason = "comprehensive dual-stack matrix covering TCP half-close, UDP, ICMP, IPv4+IPv6, acceptInbound, revocation, and zero-leak teardown"
)]
async fn run_c228_dual_stack_pair_case(
    stack_a: weneed_config_adapter::NativeTunStack,
    stack_b: weneed_config_adapter::NativeTunStack,
    max_memory_bytes: u64,
    route_local_icmp_b: bool,
) {
    use weneed_config_adapter::NativeTunStack;

    let sk_a = WgSecretKey::generate().expect("sk_a");
    let pk_a = sk_a.public_key().expect("pk_a");
    let sk_b = WgSecretKey::generate().expect("sk_b");
    let pk_b = sk_b.public_key().expect("pk_b");

    let addr_a: SocketAddr = "127.0.0.1:42101".parse().expect("sa");
    let addr_b: SocketAddr = "127.0.0.1:42102".parse().expect("sb");
    let (io_a, io_b) = in_memory_wg_channel_pair(addr_a, addr_b, Duration::ZERO, 2048);

    let cfg_a = WgEndpointDeviceConfig {
        tag: "wg-c228-a".into(),
        private_key: sk_a,
        stack: WgStackConfig {
            addresses: vec![v4_cidr("10.128.0.1", 24), v6_cidr("fd28::1", 64)],
            accept_inbound: false,
            stack: stack_a,
            max_memory_bytes,
            ..WgStackConfig::default()
        },
        amnezia: AmneziaWireConfig::default(),
        peers: vec![make_peer_spec(
            pk_b,
            [0x5Au8; 32],
            Some(addr_b),
            vec![v4_cidr("10.128.0.2", 32), v6_cidr("fd28::2", 128)],
            "peer-b",
        )],
        pre_handshake_filter: None,
        ntp_clock: None,
    };
    let cfg_b = WgEndpointDeviceConfig {
        tag: "wg-c228-b".into(),
        private_key: sk_b,
        stack: WgStackConfig {
            addresses: vec![v4_cidr("10.128.0.2", 24), v6_cidr("fd28::2", 64)],
            accept_inbound: true,
            route_local_icmp: route_local_icmp_b,
            stack: stack_b,
            max_memory_bytes,
            ..WgStackConfig::default()
        },
        amnezia: AmneziaWireConfig::default(),
        peers: vec![make_peer_spec(
            pk_a,
            [0x5Au8; 32],
            Some(addr_a),
            vec![v4_cidr("10.128.0.1", 32), v6_cidr("fd28::1", 128)],
            "peer-a",
        )],
        pre_handshake_filter: None,
        ntp_clock: None,
    };

    let (dev_a, _acc_a) = WgDevice::spawn(cfg_a, WgOuterTransport::InMemory(io_a)).expect("dev_a");
    let (dev_b, mut acc_b) =
        WgDevice::spawn(cfg_b, WgOuterTransport::InMemory(io_b)).expect("dev_b");

    assert_eq!(dev_a.handle.stack.stack_kind(), stack_a);
    assert_eq!(dev_b.handle.stack.stack_kind(), stack_b);
    if stack_a == NativeTunStack::Weneed && max_memory_bytes > 0 {
        assert_eq!(
            dev_a.handle.stack.memory_budget_bytes(),
            usize::try_from(max_memory_bytes).expect("budget fits usize")
        );
    } else if stack_a == NativeTunStack::Smoltcp {
        assert_eq!(
            dev_a.handle.stack.memory_budget_bytes(),
            WgStackConfig::default().max_total_tcp_buffer_bytes
        );
    }

    let handle_a_telemetry = dev_a.handle.stack.clone();
    let handle_b_telemetry = dev_b.handle.stack.clone();
    let handle_b_icmp = dev_b.handle.stack.clone();

    // Server task on dev_b:
    // - TCP port 8443: half-close echo (reads until client FIN, then replies and closes).
    // - TCP port 8444: hold open until peer revocation aborts the flow.
    // - UDP: echoes datagrams back to peer.
    // - ICMP (when route_local_icmp_b == true): replies explicitly via `send_icmp_echo_reply`.
    let server_stop = tokio::sync::Notify::new();
    let server_stop = Arc::new(server_stop);
    let server_stop_c = Arc::clone(&server_stop);
    let server_task = tokio::spawn(async move {
        let mut flow_tasks = tokio::task::JoinSet::new();
        loop {
            tokio::select! {
                () = server_stop_c.notified() => break,
                Some(mut tcp) = acc_b.tcp.recv() => {
                    assert_ne!(tcp.peer_id, 0, "accepted TCP flow must carry peer_id");
                    flow_tasks.spawn(async move {
                        if tcp.destination.port() == 8443 {
                            let mut received = Vec::new();
                            if tcp.stream.read_to_end(&mut received).await.is_ok() {
                                let mut reply = b"hc:".to_vec();
                                reply.extend_from_slice(&received);
                                let _ = tcp.stream.write_all(&reply).await;
                                let _ = tcp.stream.shutdown().await;
                            }
                        } else {
                            let _ = tcp.stream.write_all(b"ready").await;
                            let mut buf = [0u8; 32];
                            let _ = tcp.stream.read(&mut buf).await;
                        }
                    });
                }
                Some(mut udp) = acc_b.udp.recv() => {
                    assert_ne!(udp.peer_id, 0, "accepted UDP flow must carry peer_id");
                    flow_tasks.spawn(async move {
                        while let Some(dgram) = udp.inbound_rx.recv().await {
                            let mut reply = b"udp:".to_vec();
                            reply.extend_from_slice(&dgram.payload);
                            if udp.send_reply(dgram.dst, dgram.src, reply).await.is_err() {
                                break;
                            }
                        }
                    });
                }
                Some(icmp) = acc_b.icmp.recv() => {
                    assert_ne!(icmp.peer_id, 0, "accepted ICMP request must carry peer_id");
                    let _ = handle_b_icmp
                        .send_icmp_echo_reply(
                            icmp.dst_ip,
                            icmp.src_ip,
                            icmp.id,
                            icmp.seq,
                            &icmp.payload,
                        )
                        .await;
                }
            }
        }
        flow_tasks.abort_all();
        while flow_tasks.join_next().await.is_some() {}
    });

    // 1. ICMPv4 & ICMPv6 Echo (both local auto-reply and route_local_icmp paths)
    let rtt4 = dev_a
        .handle
        .stack
        .ping(
            IpAddr::V4(Ipv4Addr::new(10, 128, 0, 2)),
            0x2280,
            1,
            b"c228-v4-ping".to_vec(),
            Duration::from_secs(4),
        )
        .await
        .expect("ICMPv4 echo over dual-stack WG");
    assert!(rtt4 < Duration::from_secs(3));
    let rtt6 = dev_a
        .handle
        .stack
        .ping(
            IpAddr::V6("fd28::2".parse().expect("v6")),
            0x2281,
            2,
            b"c228-v6-ping".to_vec(),
            Duration::from_secs(4),
        )
        .await
        .expect("ICMPv6 echo over dual-stack WG");
    assert!(rtt6 < Duration::from_secs(3));

    // 2. TCP IPv4 + IPv6 explicit half-close (write -> shutdown(FIN) -> read server reply to EOF)
    for (target, payload) in [
        (
            "10.128.0.2:8443".parse::<SocketAddr>().expect("v4 dst"),
            b"c228-tcp-v4-halfclose".as_slice(),
        ),
        (
            "[fd28::2]:8443".parse::<SocketAddr>().expect("v6 dst"),
            b"c228-tcp-v6-halfclose".as_slice(),
        ),
    ] {
        let mut s = dev_a
            .handle
            .stack
            .dial_tcp(target, Duration::from_secs(4))
            .await
            .expect("dial tcp half-close");
        s.write_all(payload).await.expect("write payload");
        s.shutdown().await.expect("send TCP FIN half-close");
        let mut reply = Vec::new();
        tokio::time::timeout(Duration::from_secs(4), s.read_to_end(&mut reply))
            .await
            .expect("half-close reply timeout")
            .expect("read half-close reply");
        let mut expected = b"hc:".to_vec();
        expected.extend_from_slice(payload);
        assert_eq!(reply, expected, "TCP half-close mismatch for {target}");
    }

    // 3. UDP IPv4 + IPv6 round-trip
    let mut udp = dev_a.handle.stack.open_udp().await.expect("open udp");
    for (target, payload) in [
        (
            "10.128.0.2:5353".parse::<SocketAddr>().expect("v4 udp"),
            b"c228-udp-v4".as_slice(),
        ),
        (
            "[fd28::2]:5353".parse::<SocketAddr>().expect("v6 udp"),
            b"c228-udp-v6".as_slice(),
        ),
    ] {
        udp.send_to(payload.to_vec(), target)
            .await
            .expect("send udp");
        let dgram = tokio::time::timeout(Duration::from_secs(4), udp.recv_from())
            .await
            .expect("udp recv timeout")
            .expect("udp recv open");
        assert_eq!(dgram.src, target);
        let mut expected = b"udp:".to_vec();
        expected.extend_from_slice(payload);
        assert_eq!(dgram.payload, expected);
    }
    drop(udp);

    // 4. Negative: dev_a has `accept_inbound: false`, so dev_b -> dev_a TCP & ICMP must be dropped
    let blocked_tcp = dev_b
        .handle
        .stack
        .dial_tcp(
            "10.128.0.1:9999".parse().expect("v4"),
            Duration::from_millis(350),
        )
        .await;
    assert!(
        blocked_tcp.is_err(),
        "accept_inbound: false must reject unsolicited inbound TCP"
    );
    let blocked_icmp = dev_b
        .handle
        .stack
        .ping(
            IpAddr::V4(Ipv4Addr::new(10, 128, 0, 1)),
            0x2282,
            1,
            b"blocked".to_vec(),
            Duration::from_millis(300),
        )
        .await;
    assert!(
        blocked_icmp.is_err(),
        "accept_inbound: false must drop unsolicited inbound ICMP"
    );

    // 5. Live `revoke_peer` aborts active inbound TCP stream cleanly without hanging
    let mut held = dev_a
        .handle
        .stack
        .dial_tcp(
            "10.128.0.2:8444".parse().expect("v4 hold"),
            Duration::from_secs(4),
        )
        .await
        .expect("dial hold tcp");
    let mut ready = [0u8; 5];
    held.read_exact(&mut ready).await.expect("read ready");
    assert_eq!(&ready, b"ready");
    dev_b.handle.stack.revoke_peer(1).await;
    let mut probe_after_revoke = [0u8; 16];
    let after = tokio::time::timeout(Duration::from_secs(3), held.read(&mut probe_after_revoke))
        .await
        .expect("revoked flow must abort promptly");
    assert!(
        !matches!(after, Ok(n) if n > 0),
        "revoked flow must return EOF or error, got {after:?}"
    );
    drop(held);

    // 6. Clean zero-leak shutdown
    server_stop.notify_waiters();
    let _ = server_task.await;
    dev_a.stop().await;
    dev_b.stop().await;

    if stack_a == NativeTunStack::Weneed {
        let budget = handle_a_telemetry.memory_budget_bytes();
        let (used, peak) = handle_a_telemetry.memory_usage_snapshot();
        assert_eq!(used, 0, "dev_a weneed stack must release all memory on stop");
        assert!(
            peak <= budget,
            "dev_a peak usage {peak} must not exceed budget {budget}"
        );
    }
    if stack_b == NativeTunStack::Weneed {
        let budget = handle_b_telemetry.memory_budget_bytes();
        let (used, peak) = handle_b_telemetry.memory_usage_snapshot();
        assert_eq!(used, 0, "dev_b weneed stack must release all memory on stop");
        assert!(
            peak <= budget,
            "dev_b peak usage {peak} must not exceed budget {budget}"
        );
    }
}

#[tokio::test]
async fn dual_stack_weneed_and_smoltcp_tcp_half_close_udp_icmp_and_clean_shutdown() {
    use weneed_config_adapter::NativeTunStack;

    assert_eq!(
        WgStackConfig::default().stack,
        NativeTunStack::Weneed,
        "WgStackConfig default stack must be NativeTunStack::Weneed"
    );

    // 1. Default "weneed" <-> "weneed" with explicit MemoryGovernor limit + route_local_icmp=false
    run_c228_dual_stack_pair_case(
        NativeTunStack::Weneed,
        NativeTunStack::Weneed,
        2 * 1024 * 1024,
        false,
    )
    .await;

    // 2. "weneed" <-> "weneed" with route_local_icmp=true (verifies explicit send_icmp_echo_reply)
    run_c228_dual_stack_pair_case(
        NativeTunStack::Weneed,
        NativeTunStack::Weneed,
        1024 * 1024,
        true,
    )
    .await;

    // 3. Fallback "smoltcp" <-> "smoltcp"
    run_c228_dual_stack_pair_case(NativeTunStack::Smoltcp, NativeTunStack::Smoltcp, 0, false).await;

    // 4. Cross-stack wire interoperability: "weneed" client <-> "smoltcp" server
    run_c228_dual_stack_pair_case(
        NativeTunStack::Weneed,
        NativeTunStack::Smoltcp,
        1024 * 1024,
        true,
    )
    .await;
}

#[tokio::test]
async fn weneed_stack_memory_governor_limits_zero_small_and_large() {
    use weneed_config_adapter::NativeTunStack;

    for limit in [0u64, 64 * 1024, 1024 * 1024, 64 * 1024 * 1024] {
        let sk_a = WgSecretKey::generate().expect("sk_a");
        let pk_a = sk_a.public_key().expect("pk_a");
        let sk_b = WgSecretKey::generate().expect("sk_b");
        let pk_b = sk_b.public_key().expect("pk_b");

        let addr_a: SocketAddr = "127.0.0.1:42201".parse().expect("sa");
        let addr_b: SocketAddr = "127.0.0.1:42202".parse().expect("sb");
        let (io_a, io_b) = in_memory_wg_channel_pair(addr_a, addr_b, Duration::ZERO, 1024);

        let cfg_a = WgEndpointDeviceConfig {
            tag: "wg-mem-a".into(),
            private_key: sk_a,
            stack: WgStackConfig {
                addresses: vec![v4_cidr("10.129.0.1", 24)],
                accept_inbound: false,
                stack: NativeTunStack::Weneed,
                max_memory_bytes: limit,
                max_flows: 16,
                ..WgStackConfig::default()
            },
            amnezia: AmneziaWireConfig::default(),
            peers: vec![make_peer_spec(
                pk_b,
                [0; 32],
                Some(addr_b),
                vec![v4_cidr("10.129.0.2", 32)],
                "b",
            )],
            pre_handshake_filter: None,
            ntp_clock: None,
        };
        let cfg_b = WgEndpointDeviceConfig {
            tag: "wg-mem-b".into(),
            private_key: sk_b,
            stack: WgStackConfig {
                addresses: vec![v4_cidr("10.129.0.2", 24)],
                accept_inbound: true,
                stack: NativeTunStack::Weneed,
                max_memory_bytes: limit,
                max_flows: 16,
                ..WgStackConfig::default()
            },
            amnezia: AmneziaWireConfig::default(),
            peers: vec![make_peer_spec(
                pk_a,
                [0; 32],
                Some(addr_a),
                vec![v4_cidr("10.129.0.1", 32)],
                "a",
            )],
            pre_handshake_filter: None,
            ntp_clock: None,
        };

        let (dev_a, _acc_a) =
            WgDevice::spawn(cfg_a, WgOuterTransport::InMemory(io_a)).expect("spawn a");
        let (dev_b, mut acc_b) =
            WgDevice::spawn(cfg_b, WgOuterTransport::InMemory(io_b)).expect("spawn b");

        let expected_budget = if limit == 0 {
            dev_a.handle.stack.memory_budget_bytes()
        } else {
            usize::try_from(limit).expect("fits usize")
        };
        if limit == 0 {
            assert!(expected_budget >= 20 * 1024 * 1024);
        } else {
            assert_eq!(dev_a.handle.stack.memory_budget_bytes(), expected_budget);
            assert_eq!(dev_b.handle.stack.memory_budget_bytes(), expected_budget);
        }

        let srv = tokio::spawn(async move {
            if let Some(mut flow) = acc_b.tcp.recv().await {
                let mut buf = [0u8; 64];
                if let Ok(n) = flow.stream.read(&mut buf).await {
                    let _ = flow.stream.write_all(&buf[..n]).await;
                    let _ = flow.stream.shutdown().await;
                }
            }
        });

        let mut stream = dev_a
            .handle
            .stack
            .dial_tcp(
                "10.129.0.2:7000".parse().expect("dst"),
                Duration::from_secs(4),
            )
            .await
            .expect("tcp connect under memory limit");
        stream.write_all(b"governor-ok").await.expect("write");
        let mut echoed = [0u8; 11];
        stream.read_exact(&mut echoed).await.expect("read");
        assert_eq!(&echoed, b"governor-ok");
        drop(stream);
        let _ = srv.await;

        let handle_a = dev_a.handle.stack.clone();
        let handle_b = dev_b.handle.stack.clone();
        dev_a.stop().await;
        dev_b.stop().await;

        let (used_a, peak_a) = handle_a.memory_usage_snapshot();
        let (used_b, peak_b) = handle_b.memory_usage_snapshot();
        assert_eq!(used_a, 0, "limit={limit} leaked memory on dev_a");
        assert_eq!(used_b, 0, "limit={limit} leaked memory on dev_b");
        assert!(
            peak_a <= expected_budget && peak_b <= expected_budget,
            "limit={limit} exceeded budget: peak_a={peak_a}, peak_b={peak_b}, budget={expected_budget}"
        );
    }
}

#[tokio::test]
async fn weneed_stack_anti_starvation_flood_and_terminal_egress_error() {
    use super::stack::WgVirtualStack;
    use weneed_config_adapter::NativeTunStack;

    // 1. Sustained drop-flood (accept_inbound=false, udp_relay=false): `recv_batch` must yield
    // cooperatively without live-locking so `stop()` finishes well within 2 seconds.
    let (egress_tx, _egress_rx) = tokio::sync::mpsc::channel(64);
    let (stack, _acc) = WgVirtualStack::spawn(
        WgStackConfig {
            addresses: vec![v4_cidr("10.130.0.1", 24)],
            accept_inbound: false,
            udp_relay: false,
            stack: NativeTunStack::Weneed,
            max_memory_bytes: 512 * 1024,
            ..WgStackConfig::default()
        },
        egress_tx,
    )
    .expect("spawn flood stack");

    // Minimal valid IPv4 UDP packet targeting local IP (will be dropped by `udp_relay: false`).
    let udp_pkt: Vec<u8> = vec![
        0x45, 0x00, 0x00, 0x1c, 0x00, 0x01, 0x00, 0x00, 64, 17, 0x00, 0x00, 10, 130, 0, 2, 10,
        130, 0, 1, 0x13, 0x88, 0x13, 0x89, 0x00, 0x08, 0x00, 0x00,
    ];
    for _ in 0..512 {
        let _ = stack.handle.try_push_inbound_packet(1, udp_pkt.clone());
    }
    let handle_flood = stack.handle.clone();
    tokio::time::timeout(Duration::from_secs(2), stack.stop())
        .await
        .expect("drop-flood must never starve Shutdown");
    assert_eq!(handle_flood.memory_usage_snapshot().0, 0);

    // 2. Terminal egress channel close: `send_batch` must propagate BrokenPipe instead of
    // silently swallowing it, and `stop()` must terminate cleanly with zero leaked memory.
    let (egress_tx2, egress_rx2) = tokio::sync::mpsc::channel(8);
    let (stack2, _acc2) = WgVirtualStack::spawn(
        WgStackConfig {
            addresses: vec![v4_cidr("10.131.0.1", 24)],
            accept_inbound: false,
            stack: NativeTunStack::Weneed,
            max_memory_bytes: 512 * 1024,
            ..WgStackConfig::default()
        },
        egress_tx2,
    )
    .expect("spawn broken-pipe stack");
    drop(egress_rx2);

    let err = tokio::time::timeout(
        Duration::from_secs(2),
        stack2.handle.dial_tcp(
            "10.131.0.2:80".parse().expect("dst"),
            Duration::from_secs(1),
        ),
    )
    .await
    .expect("dial_tcp after terminal egress close must not hang");
    assert!(
        err.is_err(),
        "dial_tcp must fail once egress channel is closed"
    );

    let handle_bp = stack2.handle.clone();
    tokio::time::timeout(Duration::from_secs(2), stack2.stop())
        .await
        .expect("stop after terminal egress close must complete promptly");
    assert_eq!(handle_bp.memory_usage_snapshot().0, 0);
}

#[tokio::test]
async fn wireguard_weneed_stack_bbr_and_cubic_tcp_transfer() {
    use weneed_config_adapter::{NativeTunStack, WireguardTcpCongestion};
    use weneed_netstack_proto::engine::CongestionAlgorithm;

    let payload: Vec<u8> = (0..65_536usize)
        .map(|i| u8::try_from((i * 13 + 7) % 251).unwrap_or(0))
        .collect();

    for (cli_cc, srv_cc, expected_cli_algo, expected_srv_algo) in [
        (
            WireguardTcpCongestion::Bbr,
            WireguardTcpCongestion::Bbr,
            CongestionAlgorithm::Bbr,
            CongestionAlgorithm::Bbr,
        ),
        (
            WireguardTcpCongestion::Cubic,
            WireguardTcpCongestion::Cubic,
            CongestionAlgorithm::Cubic,
            CongestionAlgorithm::Cubic,
        ),
        (
            WireguardTcpCongestion::Bbr,
            WireguardTcpCongestion::Cubic,
            CongestionAlgorithm::Bbr,
            CongestionAlgorithm::Cubic,
        ),
    ] {
        let sk_cli = WgSecretKey::generate().unwrap();
        let pk_cli = sk_cli.public_key().unwrap();
        let sk_srv = WgSecretKey::generate().unwrap();
        let pk_srv = sk_srv.public_key().unwrap();

        let sock_cli = Arc::new(tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let sock_srv = Arc::new(tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let addr_srv = sock_srv.local_addr().unwrap();

        let (dev_srv, mut acc_srv) = WgDevice::spawn(
            WgEndpointDeviceConfig {
                tag: "wg-s19-srv".into(),
                private_key: sk_srv,
                stack: WgStackConfig {
                    stack: NativeTunStack::Weneed,
                    tcp_congestion: srv_cc,
                    addresses: vec![v4_cidr("10.190.0.1", 24)],
                    accept_inbound: true,
                    ..WgStackConfig::default()
                },
                amnezia: AmneziaWireConfig::default(),
                peers: vec![make_peer_spec(
                    pk_cli,
                    [0; 32],
                    None,
                    vec![v4_cidr("10.190.0.2", 32)],
                    "cli",
                )],
                pre_handshake_filter: None,
                ntp_clock: None,
            },
            WgOuterTransport::UdpSocketsWithMeta(vec![(sock_srv, false)]),
        )
        .expect("spawn server WG device");

        let (dev_cli, _acc_cli) = WgDevice::spawn(
            WgEndpointDeviceConfig {
                tag: "wg-s19-cli".into(),
                private_key: sk_cli,
                stack: WgStackConfig {
                    stack: NativeTunStack::Weneed,
                    tcp_congestion: cli_cc,
                    addresses: vec![v4_cidr("10.190.0.2", 24)],
                    accept_inbound: false,
                    ..WgStackConfig::default()
                },
                amnezia: AmneziaWireConfig::default(),
                peers: vec![make_peer_spec(
                    pk_srv,
                    [0; 32],
                    Some(addr_srv),
                    vec![v4_cidr("0.0.0.0", 0)],
                    "srv",
                )],
                pre_handshake_filter: None,
                ntp_clock: None,
            },
            WgOuterTransport::UdpSocketsWithMeta(vec![(sock_cli, false)]),
        )
        .expect("spawn client WG device");

        assert_eq!(dev_cli.handle.stack.tcp_congestion(), cli_cc);
        assert_eq!(
            dev_cli.handle.stack.weneed_congestion_algorithm(),
            Some(expected_cli_algo)
        );
        assert_eq!(dev_srv.handle.stack.tcp_congestion(), srv_cc);
        assert_eq!(
            dev_srv.handle.stack.weneed_congestion_algorithm(),
            Some(expected_srv_algo)
        );

        let echo_task = tokio::spawn(async move {
            let mut flow = acc_srv.tcp.recv().await.expect("accept WG TCP flow");
            let mut buf = Vec::new();
            flow.stream.read_to_end(&mut buf).await.expect("server read");
            flow.stream.write_all(&buf).await.expect("server echo write");
            flow.stream.shutdown().await.expect("server echo shutdown");
        });

        let cli_stream = dev_cli
            .handle
            .stack
            .dial_tcp("10.190.0.1:9443".parse().unwrap(), Duration::from_secs(5))
            .await
            .expect("dial WG TCP stream");
        let send_payload = payload.clone();
        let (mut rd, mut wr) = tokio::io::split(cli_stream);
        let write_task = tokio::spawn(async move {
            wr.write_all(&send_payload).await.expect("client write");
            wr.shutdown().await.expect("client shutdown");
        });
        let mut echoed = Vec::with_capacity(payload.len());
        tokio::time::timeout(Duration::from_secs(10), rd.read_to_end(&mut echoed))
            .await
            .expect("client read timeout")
            .expect("client read");
        write_task.await.expect("client write task");
        echo_task.await.expect("server echo task");
        assert_eq!(
            echoed, payload,
            "TCP bulk echo mismatch for cli={cli_cc:?}, srv={srv_cc:?}"
        );

        dev_cli.stop().await;
        dev_srv.stop().await;
    }
}

#[cfg(all(feature = "experimental-vless-raw-async", feature = "udp-relay"))]
#[allow(
    clippy::too_many_lines,
    reason = "tests A-07, B-31, and B-34 end-to-end against real WireguardEndpointRuntime inbound paths"
)]
mod wg_inbound_audit_tests {
    use super::*;
    use std::sync::Mutex;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use weneed_config_adapter::{NativeTunUdpNatPolicy, parse_native_config_json};
    use weneed_reality_server_flight::CancellationToken;
    use weneed_routing_core::{Destination, Host};

    use crate::native_socks_transport::{NativeDispatch, NativeFuture, NativeTcpDispatcher};
    use crate::socks_raw_async_session::RawUploadReady;
    use crate::udp_hooks::{
        ServerUdpOutboundKind, ServerUdpRoutePlan, ServerUdpRouteRequest, IcmpEchoRequest,
        UdpConnection, UdpDispatcher, UdpDispatchError, UdpFullConeOpen, UdpOpen,
        UdpRouteBucket,
    };
    use crate::wireguard::{
        WgIcmpRouteRequest, WgIcmpRouteTarget, WgIcmpRouter, WireguardEndpointRuntime,
        WireguardStartServices,
    };

    struct NoopTcpDispatcher;
    impl NativeTcpDispatcher for NoopTcpDispatcher {
        type Session = RawUploadReady;
        fn dispatch_tcp<'a>(
            &'a self,
            _request: crate::native_socks_transport::TcpDispatchRequest<'a>,
        ) -> NativeFuture<'a, Result<NativeDispatch<Self::Session>, crate::TcpDispatchError>> {
            Box::pin(async { Err(crate::TcpDispatchError::RouteRejected) })
        }
    }

    #[derive(Default)]
    struct MockRecordingUdpDispatcher {
        full_cone_calls: Mutex<Vec<(NativeTunUdpNatPolicy, NativeTunUdpNatPolicy, Option<Vec<u8>>)>>,
        server_plan_calls: Mutex<Vec<Option<Vec<u8>>>>,
        open_explicit_calls: AtomicUsize,
        open_wg_user_calls: AtomicUsize,
        icmp_forward_calls: AtomicUsize,
        outbound_tighten_secs: Option<u64>,
    }

    impl UdpDispatcher for MockRecordingUdpDispatcher {
        fn open_destination<'a>(
            &'a self,
            req: crate::udp_hooks::UdpDestinationOpenRequest<'a>,
            _cancel: &'a CancellationToken,
        ) -> NativeFuture<'a, Result<UdpOpen, UdpDispatchError>> {
            if matches!(
                req.principal.user,
                Some(weneed_routing_core::OwnedInboundUser::Account {
                    protocol: weneed_routing_core::AccountProtocol::Wireguard,
                    ..
                })
            ) {
                self.open_wg_user_calls.fetch_add(1, Ordering::AcqRel);
            }
            Box::pin(async { Err(UdpDispatchError::Unsupported) })
        }

        fn open_outbound_index<'a>(
            &'a self,
            req: crate::udp_hooks::UdpOutboundOpenRequest,
            _cancel: &'a CancellationToken,
        ) -> NativeFuture<'a, Result<UdpOpen, UdpDispatchError>> {
            let outbound_index = req.outbound_index;
            self.open_explicit_calls.fetch_add(1, Ordering::AcqRel);
            Box::pin(async move {
                let (rx_tx, rx_rx) = tokio::sync::mpsc::channel(8);
                let (tx_tx, mut tx_rx) = tokio::sync::mpsc::channel::<Vec<u8>>(8);
                tokio::spawn(async move {
                    if let Some(pkt) = tx_rx.recv().await {
                        let mut rep = b"pd:".to_vec();
                        rep.extend_from_slice(&pkt);
                        let _ = rx_tx.send(rep).await;
                    }
                });
                Ok(UdpOpen {
                    outbound_index,
                    connection: Some(UdpConnection::from_channel(rx_rx, tx_tx)),
                    stream: None,
                    udp_timeout_secs_override: None,
                })
            })
        }

        fn plan_server_udp_route<'a>(
            &'a self,
            request: ServerUdpRouteRequest,
            _cancel: &'a CancellationToken,
        ) -> NativeFuture<'a, Result<Option<ServerUdpRoutePlan>, UdpDispatchError>> {
            self.server_plan_calls
                .lock()
                .unwrap()
                .push(request.initial_payload.clone());
            Box::pin(async move {
                Ok(Some(ServerUdpRoutePlan {
                    bucket: UdpRouteBucket {
                        outbound_index: 0,
                        mapping: request.base_mapping,
                        filtering: request.base_filtering,
                    },
                    effective_target: request.logical,
                    outbound_kind: ServerUdpOutboundKind::Proxy {
                        group_cancel: None,
                        supports_multi_target: false,
                        assoc_mode: weneed_config_adapter::UdpAssociationMode::PerTarget,
                    },
                    resolver_scope: None,
                    udp_timeout_secs_override: Some(33),
                    udp_disable_domain_unmapping: false,
                }))
            })
        }

        fn open_full_cone_udp<'a>(
            &'a self,
            _self_arc: Arc<dyn UdpDispatcher>,
            req: crate::udp_hooks::UdpFullConeOpenRequest<'a>,
            _cancel: &'a CancellationToken,
        ) -> NativeFuture<'a, Result<UdpFullConeOpen, UdpDispatchError>> {
            self.full_cone_calls.lock().unwrap().push((
                req.mapping,
                req.filtering,
                req.initial_payload.map(<[u8]>::to_vec),
            ));
            let target = req.raw_target.unwrap_or_else(|| match req.logical.host() {
                Host::Ip(ip) => SocketAddr::new(*ip, req.logical.port()),
                Host::Domain(_) => "8.8.8.8:53".parse().unwrap(),
            });
            Box::pin(async move {
                let (rx_tx, rx_rx) = tokio::sync::mpsc::channel(8);
                let (tx_tx, mut tx_rx) = tokio::sync::mpsc::channel::<Vec<u8>>(8);
                tokio::spawn(async move {
                    if let Some(pkt) = tx_rx.recv().await {
                        let mut rep = b"fc:".to_vec();
                        rep.extend_from_slice(&pkt);
                        let _ = rx_tx.send(rep).await;
                    }
                });
                let conn = UdpConnection::from_channel(rx_rx, tx_tx);
                let (r, w) = conn.split();
                Ok(UdpFullConeOpen::single_connected(0, target, r, w, None, None))
            })
        }

        fn forward_icmp_echo<'a>(
            &'a self,
            req: IcmpEchoRequest,
            _cancel: &'a CancellationToken,
        ) -> NativeFuture<'a, std::io::Result<Option<Vec<u8>>>> {
            self.icmp_forward_calls.fetch_add(1, Ordering::AcqRel);
            Box::pin(async move { Ok(Some(req.payload)) })
        }

        fn tighten_udp_idle_with_outbound(
            &self,
            base_idle: Option<Duration>,
            _selected_outbound: usize,
        ) -> Option<Duration> {
            let Some(secs) = self.outbound_tighten_secs else {
                return base_idle;
            };
            let out = Duration::from_secs(secs);
            match base_idle {
                None => Some(out),
                Some(b) => Some(b.min(out)),
            }
        }
    }

    struct ModeIcmpRouter {
        mode: AtomicUsize, // 0 = Blocked, 1 = Reply, 2 = Direct
    }

    impl WgIcmpRouter for ModeIcmpRouter {
        fn route_icmp<'a>(
            &'a self,
            request: WgIcmpRouteRequest<'a>,
        ) -> std::pin::Pin<Box<dyn std::future::Future<Output = WgIcmpRouteTarget> + Send + 'a>>
        {
            let m = self.mode.load(Ordering::Acquire);
            Box::pin(async move {
                match m {
                    0 => WgIcmpRouteTarget::Blocked,
                    1 => WgIcmpRouteTarget::Reply,
                    _ => WgIcmpRouteTarget::Direct {
                        target_ip: request.dst_ip,
                        network_selection: None,
                    },
                }
            })
        }
    }

    fn build_server_wg_runtime(
        server_sk: &WgSecretKey,
        client_pk: &[u8; 32],
        listen_port: u16,
        extra_settings: serde_json::Map<String, serde_json::Value>,
        extra_general: serde_json::Map<String, serde_json::Value>,
        endpoint_policy: Option<&str>,
    ) -> Arc<WireguardEndpointRuntime> {
        let encode_b64 = |b: &[u8; 32]| <base64ct::Base64 as base64ct::Encoding>::encode_string(b);
        let mut settings = serde_json::Map::new();
        settings.insert(
            "privateKey".into(),
            serde_json::json!(encode_b64(server_sk.as_bytes())),
        );
        settings.insert("address".into(), serde_json::json!(["10.66.0.1/24"]));
        settings.insert("acceptInbound".into(), serde_json::json!(true));
        settings.insert(
            "listen".into(),
            serde_json::json!([{ "address": "127.0.0.1", "port": listen_port }]),
        );
        settings.insert(
            "peers".into(),
            serde_json::json!([{
                "name": "client-peer",
                "publicKey": encode_b64(client_pk),
                "allowedIps": ["10.66.0.2/32"]
            }]),
        );
        for (k, v) in extra_settings {
            settings.insert(k, v);
        }

        let mut general = serde_json::Map::new();
        general.insert("schema".into(), serde_json::json!({ "major": 1, "minor": 0 }));
        for (k, v) in extra_general {
            general.insert(k, v);
        }

        let mut ep = serde_json::Map::new();
        ep.insert("tag".into(), serde_json::json!("wg-srv-test"));
        ep.insert("type".into(), serde_json::json!("wireguard"));
        ep.insert("settings".into(), serde_json::Value::Object(settings));
        if let Some(p) = endpoint_policy {
            ep.insert("policy".into(), serde_json::json!(p));
        }

        let cfg = serde_json::json!({
            "general": serde_json::Value::Object(general),
            "inbound": [{
                "tag": "s-in",
                "protocol": "socks",
                "listen": { "address": "127.0.0.1", "port": 18192 },
                "settings": { "udpRelay": false }
            }],
            "outbound": [{ "tag": "direct", "protocol": "direct" }],
            "endpoints": [serde_json::Value::Object(ep)],
            "route": { "final": "direct" }
        });
        let plan = parse_native_config_json(&cfg.to_string()).expect("valid server WG config");
        let wg_plan = plan.endpoints()[0].wireguard().clone();
        let ntp = Arc::new(weneed_platform_net::ntp_clock::NtpClock::new(false));
        let policy = Arc::new(crate::PolicyEnforcer::new(
            plan.connection_policy().clone(),
            Arc::clone(&ntp),
        ));
        let stats: crate::stats_hooks::DynStatsCollector =
            Arc::new(crate::stats_hooks::NoopStatsSink);
        let backend = crate::server_resolution::ServerResolutionBackend::configured(Arc::new(
            std::sync::OnceLock::new(),
        ));
        Arc::new(
            WireguardEndpointRuntime::new(
                wg_plan,
                crate::PlatformNetwork::default(),
                #[cfg(target_os = "linux")]
                None,
                backend,
                policy,
                stats,
                ntp,
                weneed_platform_net::connection_budget::StreamBudget::default(),
                Arc::new(crate::vless_raw_state::RawCounters::default()),
            )
            .with_resource_budgets(Some(
                weneed_platform_net::connection_budget::CoreResourceBudgets::from_limits(plan.limits()),
            )),
        )
    }

    fn free_udp_port() -> u16 {
        let sock = std::net::UdpSocket::bind("127.0.0.1:0").expect("bind ephemeral udp");
        sock.local_addr().expect("local addr").port()
    }

    #[tokio::test]
    async fn wireguard_inbound_udp_preserves_address_dependent_and_initial_payload() {
        // 1. Full-Cone path with `mapping: "addressDependent"`, `filtering: "addressDependent"`.
        let srv_sk = WgSecretKey::generate().unwrap();
        let srv_pk = srv_sk.public_key().unwrap();
        let cli_sk = WgSecretKey::generate().unwrap();
        let cli_pk = cli_sk.public_key().unwrap();

        let mut extra = serde_json::Map::new();
        extra.insert(
            "udpNat".into(),
            serde_json::json!({ "mapping": "addressDependent", "filtering": "addressDependent" }),
        );
        let srv_rt = build_server_wg_runtime(
            &srv_sk,
            &cli_pk,
            free_udp_port(),
            extra,
            serde_json::Map::new(),
            None,
        );
        let bound = srv_rt.bind_listeners().expect("bind server wg");
        let srv_addr = bound[0];

        let mock_udp = Arc::new(MockRecordingUdpDispatcher::default());
        let services = WireguardStartServices {
            tcp_dispatcher: Arc::new(NoopTcpDispatcher),
            udp_dispatcher: Some(Arc::clone(&mock_udp) as Arc<dyn UdpDispatcher>),
            dns_hijack: None,
            icmp_router: Arc::new(ModeIcmpRouter {
                mode: AtomicUsize::new(1),
            }),
            outbound_tags: Arc::from([Box::from("direct")]),
        };
        let cancel = CancellationToken::new();
        srv_rt
            .start(Some(services), cancel.clone())
            .await
            .expect("start srv_rt");

        let cli_sock = Arc::new(tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let (cli_dev, _acc) = WgDevice::spawn(
            WgEndpointDeviceConfig {
                tag: "wg-cli-fc".into(),
                private_key: cli_sk,
                stack: WgStackConfig {
                    addresses: vec![v4_cidr("10.66.0.2", 24)],
                    accept_inbound: false,
                    ..WgStackConfig::default()
                },
                amnezia: AmneziaWireConfig::default(),
                peers: vec![make_peer_spec(
                    srv_pk,
                    [0; 32],
                    Some(srv_addr),
                    vec![v4_cidr("0.0.0.0", 0)],
                    "srv",
                )],
                pre_handshake_filter: None,
                ntp_clock: None,
            },
            WgOuterTransport::UdpSocketsWithMeta(vec![(cli_sock, false)]),
        )
        .expect("spawn cli_dev");

        let mut cli_udp = cli_dev.handle.stack.open_udp().await.expect("open cli udp");
        cli_udp
            .send_to(b"WG_SNIFF_PAYLOAD_FC".to_vec(), "198.51.100.9:443".parse().unwrap())
            .await
            .expect("send fc udp");
        let reply = tokio::time::timeout(Duration::from_secs(4), cli_udp.recv_from())
            .await
            .expect("fc reply timeout")
            .expect("fc reply");
        assert_eq!(reply.payload, b"fc:WG_SNIFF_PAYLOAD_FC");

        {
            let calls = mock_udp.full_cone_calls.lock().unwrap();
            assert_eq!(calls.len(), 1);
            assert_eq!(calls[0].0, NativeTunUdpNatPolicy::AddressDependent);
            assert_eq!(calls[0].1, NativeTunUdpNatPolicy::AddressDependent);
            assert_eq!(calls[0].2.as_deref(), Some(b"WG_SNIFF_PAYLOAD_FC".as_slice()));
        }

        cli_dev.stop().await;
        cancel.cancel();
        srv_rt.stop_and_drain(Duration::from_secs(2)).await;

        // 2. Per-destination path (`mapping: "addressAndPortDependent"`) passes `initial_payload`
        //    to `plan_server_udp_route` and reuses the planned outbound via `open_outbound_index`.
        let srv_sk2 = WgSecretKey::generate().unwrap();
        let srv_pk2 = srv_sk2.public_key().unwrap();
        let cli_sk2 = WgSecretKey::generate().unwrap();
        let cli_pk2 = cli_sk2.public_key().unwrap();

        let mut extra2 = serde_json::Map::new();
        extra2.insert(
            "udpNat".into(),
            serde_json::json!({
                "mapping": "addressAndPortDependent",
                "filtering": "addressAndPortDependent"
            }),
        );
        let srv_rt2 = build_server_wg_runtime(
            &srv_sk2,
            &cli_pk2,
            free_udp_port(),
            extra2,
            serde_json::Map::new(),
            None,
        );
        let bound2 = srv_rt2.bind_listeners().expect("bind server wg 2");
        let srv_addr2 = bound2[0];

        let mock_udp2 = Arc::new(MockRecordingUdpDispatcher::default());
        let services2 = WireguardStartServices {
            tcp_dispatcher: Arc::new(NoopTcpDispatcher),
            udp_dispatcher: Some(Arc::clone(&mock_udp2) as Arc<dyn UdpDispatcher>),
            dns_hijack: None,
            icmp_router: Arc::new(ModeIcmpRouter {
                mode: AtomicUsize::new(1),
            }),
            outbound_tags: Arc::from([Box::from("direct")]),
        };
        let cancel2 = CancellationToken::new();
        srv_rt2
            .start(Some(services2), cancel2.clone())
            .await
            .expect("start srv_rt2");

        let cli_sock2 = Arc::new(tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let (cli_dev2, _acc2) = WgDevice::spawn(
            WgEndpointDeviceConfig {
                tag: "wg-cli-pd".into(),
                private_key: cli_sk2,
                stack: WgStackConfig {
                    addresses: vec![v4_cidr("10.66.0.2", 24)],
                    accept_inbound: false,
                    ..WgStackConfig::default()
                },
                amnezia: AmneziaWireConfig::default(),
                peers: vec![make_peer_spec(
                    srv_pk2,
                    [0; 32],
                    Some(srv_addr2),
                    vec![v4_cidr("0.0.0.0", 0)],
                    "srv2",
                )],
                pre_handshake_filter: None,
                ntp_clock: None,
            },
            WgOuterTransport::UdpSocketsWithMeta(vec![(cli_sock2, false)]),
        )
        .expect("spawn cli_dev2");

        let mut cli_udp2 = cli_dev2.handle.stack.open_udp().await.expect("open cli udp 2");
        cli_udp2
            .send_to(b"WG_SNIFF_PAYLOAD_PD".to_vec(), "198.51.100.10:443".parse().unwrap())
            .await
            .expect("send pd udp");
        let reply2 = tokio::time::timeout(Duration::from_secs(4), cli_udp2.recv_from())
            .await
            .expect("pd reply timeout")
            .expect("pd reply");
        assert_eq!(reply2.payload, b"pd:WG_SNIFF_PAYLOAD_PD");

        {
            let plans = mock_udp2.server_plan_calls.lock().unwrap();
            assert_eq!(plans.len(), 1);
            assert_eq!(plans[0].as_deref(), Some(b"WG_SNIFF_PAYLOAD_PD".as_slice()));
        }
        assert_eq!(
            mock_udp2.open_explicit_calls.load(Ordering::Acquire),
            1,
            "per-destination WG inbound must reuse plan_server_udp_route via open_outbound_index"
        );
        assert_eq!(
            mock_udp2.open_wg_user_calls.load(Ordering::Acquire),
            0,
            "per-destination WG inbound must keep the payload-aware route plan"
        );

        cli_dev2.stop().await;
        cancel2.cancel();
        srv_rt2.stop_and_drain(Duration::from_secs(2)).await;
    }

    #[test]
    fn wireguard_policy_timeouts_and_5_level_udp_timeout_chain() {
        let srv_sk = WgSecretKey::generate().unwrap();
        let cli_sk = WgSecretKey::generate().unwrap();
        let cli_pk = cli_sk.public_key().unwrap();

        let mut general = serde_json::Map::new();
        general.insert(
            "connectionPolicy".into(),
            serde_json::json!({
                "handshakeTimeoutSecs": 25,
                "connIdleTimeoutSecs": 180,
                "udpIdleTimeoutSecs": 90,
                "profiles": {
                    "unlimited": {
                        "handshakeTimeoutSecs": 12,
                        "connIdleTimeoutSecs": 0,
                        "udpIdleTimeoutSecs": 0
                    },
                    "fast-peer": {
                        "handshakeTimeoutSecs": 7,
                        "udpIdleTimeoutSecs": 40
                    }
                }
            }),
        );

        // 1. Default policy (no explicit settings.udpTimeoutSecs): inherits 25s / 180s and tightens with outbound (20s).
        let rt_default = build_server_wg_runtime(
            &srv_sk,
            &cli_pk,
            51841,
            serde_json::Map::new(),
            general.clone(),
            None,
        );
        assert_eq!(
            rt_default.effective_stack_timeouts(),
            (Duration::from_secs(25), Duration::from_secs(180))
        );
        assert_eq!(
            rt_default.effective_inbound_handshake_timeout(None),
            Duration::from_secs(25)
        );
        assert_eq!(
            rt_default.effective_inbound_handshake_timeout(Some("fast-peer")),
            Duration::from_secs(7)
        );

        let disp_tight: Arc<dyn UdpDispatcher> = Arc::new(MockRecordingUdpDispatcher {
            outbound_tighten_secs: Some(20),
            ..MockRecordingUdpDispatcher::default()
        });
        let disp_none: Arc<dyn UdpDispatcher> = Arc::new(MockRecordingUdpDispatcher::default());

        // Route override = 0 -> unlimited (None), beats outbound tightening.
        assert_eq!(
            rt_default.resolve_udp_idle_timeout(None, Some(0), Some(0), Some(&disp_tight)),
            None
        );
        // Route override = 12 -> 12s, beats policy & outbound.
        assert_eq!(
            rt_default.resolve_udp_idle_timeout(None, Some(12), Some(0), Some(&disp_tight)),
            Some(Duration::from_secs(12))
        );
        // No route override, omitted settings.udpTimeoutSecs -> tightened by outbound 20s < policy 90s.
        assert_eq!(
            rt_default.resolve_udp_idle_timeout(None, None, Some(0), Some(&disp_tight)),
            Some(Duration::from_secs(20))
        );
        // No outbound tightening -> peer policy 40s overrides default 90s.
        assert_eq!(
            rt_default.resolve_udp_idle_timeout(Some("fast-peer"), None, Some(0), Some(&disp_none)),
            Some(Duration::from_secs(40))
        );

        // 2. Explicit `settings.udpTimeoutSecs: 45` MUST NOT be tightened by shorter outbound policy (20s),
        //    but route override still takes precedence over it!
        let mut extra_explicit = serde_json::Map::new();
        extra_explicit.insert("udpTimeoutSecs".into(), serde_json::json!(45));
        let rt_explicit = build_server_wg_runtime(
            &srv_sk,
            &cli_pk,
            51842,
            extra_explicit,
            general.clone(),
            None,
        );
        assert_eq!(
            rt_explicit.resolve_udp_idle_timeout(None, None, Some(0), Some(&disp_tight)),
            Some(Duration::from_secs(45))
        );
        assert_eq!(
            rt_explicit.resolve_udp_idle_timeout(None, Some(15), Some(0), Some(&disp_tight)),
            Some(Duration::from_secs(15))
        );

        // 3. `endpoints[].policy: "unlimited"` -> `connIdleTimeoutSecs: 0` & `udpIdleTimeoutSecs: 0`
        //    mean unlimited (`Duration::ZERO` on stack idle, `None` UDP idle without outbound override).
        let rt_unlimited = build_server_wg_runtime(
            &srv_sk,
            &cli_pk,
            51843,
            serde_json::Map::new(),
            general,
            Some("unlimited"),
        );
        assert_eq!(
            rt_unlimited.effective_stack_timeouts(),
            (Duration::from_secs(12), Duration::ZERO)
        );
        assert_eq!(
            rt_unlimited.effective_inbound_handshake_timeout(None),
            Duration::from_secs(12)
        );
        assert_eq!(
            rt_unlimited.resolve_udp_idle_timeout(None, None, Some(0), Some(&disp_none)),
            None
        );
    }

    #[tokio::test]
    async fn wireguard_inbound_icmp_blocked_never_forwards_to_udp_dispatcher() {
        let srv_sk = WgSecretKey::generate().unwrap();
        let srv_pk = srv_sk.public_key().unwrap();
        let cli_sk = WgSecretKey::generate().unwrap();
        let cli_pk = cli_sk.public_key().unwrap();

        let srv_rt = build_server_wg_runtime(
            &srv_sk,
            &cli_pk,
            free_udp_port(),
            serde_json::Map::new(),
            serde_json::Map::new(),
            None,
        );
        let bound = srv_rt.bind_listeners().expect("bind srv");
        let srv_addr = bound[0];

        let mock_udp = Arc::new(MockRecordingUdpDispatcher::default());
        let icmp_router = Arc::new(ModeIcmpRouter {
            mode: AtomicUsize::new(0), // Blocked!
        });
        let services = WireguardStartServices {
            tcp_dispatcher: Arc::new(NoopTcpDispatcher),
            udp_dispatcher: Some(Arc::clone(&mock_udp) as Arc<dyn UdpDispatcher>),
            dns_hijack: None,
            icmp_router: Arc::clone(&icmp_router) as Arc<dyn WgIcmpRouter>,
            outbound_tags: Arc::from([Box::from("direct")]),
        };
        let cancel = CancellationToken::new();
        srv_rt
            .start(Some(services), cancel.clone())
            .await
            .expect("start srv");

        let cli_sock = Arc::new(tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let (cli_dev, _acc) = WgDevice::spawn(
            WgEndpointDeviceConfig {
                tag: "wg-cli-b34".into(),
                private_key: cli_sk,
                stack: WgStackConfig {
                    addresses: vec![v4_cidr("10.66.0.2", 24)],
                    accept_inbound: false,
                    ..WgStackConfig::default()
                },
                amnezia: AmneziaWireConfig::default(),
                peers: vec![make_peer_spec(
                    srv_pk,
                    [0; 32],
                    Some(srv_addr),
                    vec![v4_cidr("0.0.0.0", 0)],
                    "srv",
                )],
                pre_handshake_filter: None,
                ntp_clock: None,
            },
            WgOuterTransport::UdpSocketsWithMeta(vec![(cli_sock, false)]),
        )
        .expect("spawn cli");

        // Warm up handshake via local tunnel IP (10.66.0.1) so ICMP test has live session.
        // First set router to Reply to ensure handshake completes quickly.
        icmp_router.mode.store(1, Ordering::Release);
        cli_dev
            .handle
            .stack
            .ping(
                IpAddr::V4(Ipv4Addr::new(10, 66, 0, 1)),
                1,
                1,
                b"warmup".to_vec(),
                Duration::from_secs(4),
            )
            .await
            .expect("warmup ping");
        assert_eq!(mock_udp.icmp_forward_calls.load(Ordering::Acquire), 0);

        // Blocked routes must drop the packet without calling forward_icmp_echo.
        icmp_router.mode.store(0, Ordering::Release);
        let blocked_res = cli_dev
            .handle
            .stack
            .ping(
                IpAddr::V4(Ipv4Addr::new(198, 51, 100, 88)),
                2,
                1,
                b"blocked-icmp".to_vec(),
                Duration::from_millis(350),
            )
            .await;
        assert!(
            blocked_res.is_err(),
            "WgIcmpRouteTarget::Blocked must not reply"
        );
        assert_eq!(
            mock_udp.icmp_forward_calls.load(Ordering::Acquire),
            0,
            "WgIcmpRouteTarget::Blocked must NEVER invoke udp_dispatcher.forward_icmp_echo"
        );

        // Positive contrast: Direct DOES invoke udp_dispatcher.forward_icmp_echo and returns reply.
        icmp_router.mode.store(2, Ordering::Release);
        let direct_res = cli_dev
            .handle
            .stack
            .ping(
                IpAddr::V4(Ipv4Addr::new(198, 51, 100, 88)),
                3,
                1,
                b"direct-icmp".to_vec(),
                Duration::from_secs(3),
            )
            .await;
        assert!(direct_res.is_ok(), "Direct ICMP must receive mocked echo reply");
        assert_eq!(mock_udp.icmp_forward_calls.load(Ordering::Acquire), 1);

        cli_dev.stop().await;
        cancel.cancel();
        srv_rt.stop_and_drain(Duration::from_secs(2)).await;
    }

    #[tokio::test]
    async fn wireguard_endpoint_runtime_wires_stack_and_max_memory_bytes() {
        use weneed_config_adapter::{NativeTunStack, WireguardTcpCongestion};
        use weneed_netstack_proto::engine::CongestionAlgorithm;

        let srv_sk = WgSecretKey::generate().unwrap();
        let cli_sk = WgSecretKey::generate().unwrap();
        let cli_pk = cli_sk.public_key().unwrap();

        // 1. Default omitted `settings.stack` -> NativeTunStack::Weneed + BBR + general.limits.maxMemoryBytes wired.
        let mut extra_general = serde_json::Map::new();
        extra_general.insert(
            "limits".into(),
            serde_json::json!({ "maxMemoryBytes": 1_048_576 }),
        );
        let rt_default = build_server_wg_runtime(
            &srv_sk,
            &cli_pk,
            free_udp_port(),
            serde_json::Map::new(),
            extra_general.clone(),
            None,
        );
        assert_eq!(rt_default.stack_kind(), NativeTunStack::Weneed);
        assert_eq!(rt_default.tcp_congestion(), WireguardTcpCongestion::Bbr);
        let cancel_w = CancellationToken::new();
        rt_default
            .start(None, cancel_w.clone())
            .await
            .expect("start default weneed runtime");
        assert_eq!(
            rt_default.stack_memory_budget_bytes(),
            Some(1_048_576),
            "general.limits.maxMemoryBytes must wire into WireGuard weneed MemoryGovernor"
        );
        assert_eq!(
            rt_default.stack_congestion_algorithm(),
            Some(CongestionAlgorithm::Bbr),
            "default WireGuard weneed stack must run BBR"
        );
        cancel_w.cancel();
        rt_default.stop_and_drain(Duration::from_secs(2)).await;

        // 2. Explicit `"stack": "smoltcp"` fallback -> NativeTunStack::Smoltcp (no weneed MemoryGovernor).
        let mut extra_smol = serde_json::Map::new();
        extra_smol.insert("stack".into(), serde_json::json!("smoltcp"));
        let rt_smol = build_server_wg_runtime(
            &srv_sk,
            &cli_pk,
            free_udp_port(),
            extra_smol,
            extra_general,
            None,
        );
        assert_eq!(rt_smol.stack_kind(), NativeTunStack::Smoltcp);
        let cancel_s = CancellationToken::new();
        rt_smol
            .start(None, cancel_s.clone())
            .await
            .expect("start smoltcp fallback runtime");
        assert_eq!(
            rt_smol.stack_memory_budget_bytes(),
            Some(WgStackConfig::default().max_total_tcp_buffer_bytes)
        );
        assert_eq!(rt_smol.stack_memory_usage_snapshot(), Some((0, 0)));
        assert_eq!(rt_smol.stack_congestion_algorithm(), None);
        cancel_s.cancel();
        rt_smol.stop_and_drain(Duration::from_secs(2)).await;
        assert_eq!(rt_smol.stack_memory_budget_bytes(), None);
    }

    struct LoopbackTcpDispatcher {
        echo_addr: SocketAddr,
    }

    impl NativeTcpDispatcher for LoopbackTcpDispatcher {
        type Session = RawUploadReady;

        fn dispatch_tcp<'a>(
            &'a self,
            _request: crate::native_socks_transport::TcpDispatchRequest<'a>,
        ) -> NativeFuture<'a, Result<NativeDispatch<Self::Session>, crate::TcpDispatchError>> {
            let addr = self.echo_addr;
            Box::pin(async move {
                let tcp = tokio::net::TcpStream::connect(addr)
                    .await
                    .map_err(|_| crate::TcpDispatchError::Internal)?;
                let facts = Arc::new(crate::vless_raw_state::RawSessionFacts::new());
                let counters = Arc::new(crate::vless_raw_state::RawCounters::default());
                let owned = crate::vless_raw_io::OwnedRawIo::new(
                    crate::vless_raw_io::RawIo::Plain(tcp),
                    Arc::clone(&facts),
                    &counters,
                )
                .map_err(|_| crate::TcpDispatchError::Internal)?;
                let (reader, writer) = crate::vless_raw_io::split_direct(owned, facts, counters);
                Ok(NativeDispatch::UploadReady(RawUploadReady::Vless(
                    crate::socks_raw_async_session::VlessRawUploadReady {
                        reader,
                        writer,
                        #[cfg(feature = "transport-ws")]
                        maintenance: None,
                    },
                )))
            })
        }
    }

    fn build_client_wg_runtime(
        client_sk: &WgSecretKey,
        server_pk: &[u8; 32],
        server_addr: SocketAddr,
        extra_settings: serde_json::Map<String, serde_json::Value>,
    ) -> Arc<WireguardEndpointRuntime> {
        let encode_b64 = |b: &[u8; 32]| <base64ct::Base64 as base64ct::Encoding>::encode_string(b);
        let mut settings = serde_json::Map::new();
        settings.insert(
            "privateKey".into(),
            serde_json::json!(encode_b64(client_sk.as_bytes())),
        );
        settings.insert("address".into(), serde_json::json!(["10.66.0.2/24"]));
        settings.insert(
            "peers".into(),
            serde_json::json!([{
                "name": "server-peer",
                "publicKey": encode_b64(server_pk),
                "endpoint": { "address": server_addr.ip().to_string(), "port": server_addr.port() },
                "allowedIps": ["0.0.0.0/0"]
            }]),
        );
        for (k, v) in extra_settings {
            settings.insert(k, v);
        }
        let cfg = serde_json::json!({
            "general": { "schema": { "major": 1, "minor": 0 } },
            "outbound": [{ "tag": "direct", "protocol": "direct" }],
            "endpoints": [{
                "tag": "wg-cli-test",
                "type": "wireguard",
                "settings": serde_json::Value::Object(settings)
            }],
            "route": { "final": "direct" }
        });
        let plan = parse_native_config_json(&cfg.to_string()).expect("valid client WG config");
        let wg_plan = plan.endpoints()[0].wireguard().clone();
        let ntp = Arc::new(weneed_platform_net::ntp_clock::NtpClock::new(false));
        let policy = Arc::new(crate::PolicyEnforcer::new(
            plan.connection_policy().clone(),
            Arc::clone(&ntp),
        ));
        let stats: crate::stats_hooks::DynStatsCollector =
            Arc::new(crate::stats_hooks::NoopStatsSink);
        let backend = crate::server_resolution::ServerResolutionBackend::configured(Arc::new(
            std::sync::OnceLock::new(),
        ));
        Arc::new(
            WireguardEndpointRuntime::new(
                wg_plan,
                crate::PlatformNetwork::default(),
                #[cfg(target_os = "linux")]
                None,
                backend,
                policy,
                stats,
                ntp,
                weneed_platform_net::connection_budget::StreamBudget::default(),
                Arc::new(crate::vless_raw_state::RawCounters::default()),
            )
            .with_resource_budgets(Some(
                weneed_platform_net::connection_budget::CoreResourceBudgets::from_limits(plan.limits()),
            )),
        )
    }

    #[tokio::test]
    async fn wireguard_endpoint_runtime_threads_tcp_congestion_bbr_and_cubic_end_to_end() {
        use weneed_config_adapter::WireguardTcpCongestion;
        use weneed_netstack_proto::engine::CongestionAlgorithm;
        use weneed_routing_core::Network;

        use crate::native_socks_transport::{
            NativeSocksRead, NativeSocksWrite, NativeStreamingWrite,
        };

        let echo_listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind echo tcp listener");
        let echo_addr = echo_listener.local_addr().expect("echo addr");
        let echo_task = tokio::spawn(async move {
            while let Ok((mut stream, _)) = echo_listener.accept().await {
                tokio::spawn(async move {
                    let mut buf = Vec::new();
                    if stream.read_to_end(&mut buf).await.is_ok() {
                        let _ = stream.write_all(&buf).await;
                        let _ = stream.shutdown().await;
                    }
                });
            }
        });

        let payload: Vec<u8> = (0..49_152usize)
            .map(|i| u8::try_from((i * 17 + 3) % 251).unwrap_or(0))
            .collect();

        for (cli_json, srv_json, expected_cli_cc, expected_srv_cc, expected_cli_algo, expected_srv_algo) in [
            (
                None,
                None,
                WireguardTcpCongestion::Bbr,
                WireguardTcpCongestion::Bbr,
                CongestionAlgorithm::Bbr,
                CongestionAlgorithm::Bbr,
            ),
            (
                Some("bbr"),
                Some("bbr"),
                WireguardTcpCongestion::Bbr,
                WireguardTcpCongestion::Bbr,
                CongestionAlgorithm::Bbr,
                CongestionAlgorithm::Bbr,
            ),
            (
                Some("cubic"),
                Some("cubic"),
                WireguardTcpCongestion::Cubic,
                WireguardTcpCongestion::Cubic,
                CongestionAlgorithm::Cubic,
                CongestionAlgorithm::Cubic,
            ),
        ] {
            let srv_sk = WgSecretKey::generate().unwrap();
            let srv_pk = srv_sk.public_key().unwrap();
            let cli_sk = WgSecretKey::generate().unwrap();
            let cli_pk = cli_sk.public_key().unwrap();

            let mut srv_extra = serde_json::Map::new();
            if let Some(cc) = srv_json {
                srv_extra.insert("tcpCongestion".into(), serde_json::json!(cc));
            }
            let srv_rt = build_server_wg_runtime(
                &srv_sk,
                &cli_pk,
                free_udp_port(),
                srv_extra,
                serde_json::Map::new(),
                None,
            );
            assert_eq!(srv_rt.tcp_congestion(), expected_srv_cc);
            let srv_addr = srv_rt.bind_listeners().expect("bind srv")[0];

            let services = WireguardStartServices {
                tcp_dispatcher: Arc::new(LoopbackTcpDispatcher { echo_addr }),
                udp_dispatcher: None,
                dns_hijack: None,
                icmp_router: Arc::new(ModeIcmpRouter {
                    mode: AtomicUsize::new(1),
                }),
                outbound_tags: Arc::from([Box::from("direct")]),
            };
            let cancel = CancellationToken::new();
            srv_rt
                .start(Some(services), cancel.clone())
                .await
                .expect("start srv runtime");
            assert_eq!(
                srv_rt.stack_congestion_algorithm(),
                Some(expected_srv_algo),
                "server ShardedNetstack congestion algorithm mismatch for srv_json={srv_json:?}"
            );

            let mut cli_extra = serde_json::Map::new();
            if let Some(cc) = cli_json {
                cli_extra.insert("tcpCongestion".into(), serde_json::json!(cc));
            }
            let cli_rt = build_client_wg_runtime(&cli_sk, &srv_pk, srv_addr, cli_extra);
            assert_eq!(cli_rt.tcp_congestion(), expected_cli_cc);
            cli_rt
                .start(None, cancel.clone())
                .await
                .expect("start cli runtime");
            assert_eq!(
                cli_rt.stack_congestion_algorithm(),
                Some(expected_cli_algo),
                "client ShardedNetstack congestion algorithm mismatch for cli_json={cli_json:?}"
            );

            let target = Destination::new(
                Network::Tcp,
                Host::Ip(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 44))),
                8443,
            );
            let facts = Arc::new(crate::vless_raw_state::RawSessionFacts::new());
            let counters = Arc::new(crate::vless_raw_state::RawCounters::default());
            let ready = cli_rt
                .connect_raw_tcp(
                    &target,
                    Instant::now() + Duration::from_secs(6),
                    &cancel,
                    facts,
                    &counters,
                )
                .await
                .expect("connect_raw_tcp through WireGuard runtime");
            let RawUploadReady::Vless(vless) = ready else {
                unreachable!("WireGuard connect_raw_tcp always returns RawUploadReady::Vless");
            };
            let mut reader = vless.reader;
            let mut writer = vless.writer;

            let to_send = payload.clone();
            let write_fut = tokio::spawn(async move {
                let mut offset = 0usize;
                while offset < to_send.len() {
                    let n = writer
                        .write(&to_send[offset..])
                        .await
                        .expect("client RawWriter write");
                    assert!(n > 0, "RawWriter write returned 0");
                    offset += n;
                }
                writer
                    .finish_upload()
                    .await
                    .expect("client RawWriter half-close");
                writer
                    .close_session()
                    .await
                    .expect("client RawWriter close");
            });

            let mut received = Vec::with_capacity(payload.len());
            let mut chunk = vec![0u8; 8192];
            tokio::time::timeout(Duration::from_secs(10), async {
                loop {
                    let n = reader.read(&mut chunk).await.expect("client RawReader read");
                    if n == 0 {
                        break;
                    }
                    received.extend_from_slice(&chunk[..n]);
                }
            })
            .await
            .expect("client RawReader echo timeout");
            write_fut.await.expect("client writer task");
            assert_eq!(
                received, payload,
                "end-to-end WireGuard runtime TCP echo mismatch for cli={cli_json:?}, srv={srv_json:?}"
            );

            cancel.cancel();
            cli_rt.stop_and_drain(Duration::from_secs(2)).await;
            srv_rt.stop_and_drain(Duration::from_secs(2)).await;
        }

        echo_task.abort();
    }

    #[tokio::test]
    async fn simultaneous_handshake_initiations_do_not_clobber_responses_or_stall_tunnel() {
        let sk_a = WgSecretKey::from_raw_bytes([0x11u8; 32]).expect("sk_a");
        let pk_a = sk_a.public_key().expect("pk_a");
        let sk_b = WgSecretKey::from_raw_bytes([0x22u8; 32]).expect("sk_b");
        let pk_b = sk_b.public_key().expect("pk_b");
        let psk = [0x33u8; 32];
        let tai_a = super::super::crypto::Tai64nClock::new();
        let tai_b = super::super::crypto::Tai64nClock::new();
        let amz = AmneziaWireConfig::default();

        let mut peers_a = [
            super::super::protocol::WgPeerProtocol::new(1, &sk_a, pk_b, psk, [0; 3])
                .expect("proto_a"),
        ];
        let mut peers_b = [
            super::super::protocol::WgPeerProtocol::new(1, &sk_b, pk_a, psk, [0; 3])
                .expect("proto_b"),
        ];

        // Both peers emit Initiation simultaneously before receiving the peer's Initiation.
        let init_a = super::super::protocol::build_initiation_datagrams(
            &sk_a,
            &pk_a,
            &mut peers_a[0],
            101,
            &tai_a,
            &amz,
        )
        .expect("init_a");
        let init_b = super::super::protocol::build_initiation_datagrams(
            &sk_b,
            &pk_b,
            &mut peers_b[0],
            202,
            &tai_b,
            &amz,
        )
        .expect("init_b");

        let super::super::protocol::DecodedPacket::Initiation {
            wire_without_pad_and_trailer: init_a_msg,
        } = super::super::protocol::decode_outer_packet(&init_a[0], &amz)
        else {
            panic!("expected initiation A");
        };
        let super::super::protocol::DecodedPacket::Initiation {
            wire_without_pad_and_trailer: init_b_msg,
        } = super::super::protocol::decode_outer_packet(&init_b[0], &amz)
        else {
            panic!("expected initiation B");
        };

        // Both peers act as responders while their own InitiationCreated is still in flight.
        let mut wrong_peer = super::super::protocol::WgPeerProtocol::new(99, &sk_a, pk_a, psk, [0; 3])
            .expect("mismatched peer");
        let preflight = super::super::protocol::decrypt_initiation_message(&sk_a, &pk_a, &init_b_msg)
            .expect("recover B public key");
        assert!(preflight.consume(&mut wrong_peer, true).is_none());
        assert_eq!(wrong_peer.handshake.last_timestamp, [0; 12]);
        assert!(wrong_peer.handshake.last_initiation_consumed.is_none());

        let preflight = super::super::protocol::decrypt_initiation_message(&sk_a, &pk_a, &init_b_msg)
            .expect("recover B public key for A");
        let consumed_b_on_a = preflight
            .consume(&mut peers_a[0], true)
            .expect("A consumes B initiation");
        let (resp_from_a, _kp_a_next) = super::super::protocol::build_response_datagram(
            &mut peers_a[0],
            consumed_b_on_a,
            103,
            &amz,
        )
        .expect("A builds response");

        let preflight = super::super::protocol::decrypt_initiation_message(&sk_b, &pk_b, &init_a_msg)
            .expect("recover A public key for B");
        let consumed_a_on_b = preflight
            .consume(&mut peers_b[0], true)
            .expect("B consumes A initiation");
        let (resp_from_b, _kp_b_next) = super::super::protocol::build_response_datagram(
            &mut peers_b[0],
            consumed_a_on_b,
            204,
            &amz,
        )
        .expect("B builds response");

        // Both crossing Responses MUST still validate against the preserved initiator state,
        // and consuming a Response must clear handshake.local_index so future rekeys never
        // evict the active session's local_index.
        let super::super::protocol::DecodedPacket::Response {
            wire_without_pad_and_trailer: resp_b_msg,
        } = super::super::protocol::decode_outer_packet(&resp_from_b, &amz)
        else {
            panic!("expected response from B");
        };
        let super::super::protocol::DecodedPacket::Response {
            wire_without_pad_and_trailer: resp_a_msg,
        } = super::super::protocol::decode_outer_packet(&resp_from_a, &amz)
        else {
            panic!("expected response from A");
        };

        let kp_a_cur = super::super::protocol::consume_response_message(
            &sk_a,
            &resp_b_msg,
            &mut peers_a[0],
            &amz,
        )
        .expect("A consumes crossing response from B");
        assert_eq!(kp_a_cur.local_index, 101);
        assert_eq!(peers_a[0].handshake.local_index, 0);

        let kp_b_cur = super::super::protocol::consume_response_message(
            &sk_b,
            &resp_a_msg,
            &mut peers_b[0],
            &amz,
        )
        .expect("B consumes crossing response from A");
        assert_eq!(kp_b_cur.local_index, 202);
        assert_eq!(peers_b[0].handshake.local_index, 0);

        // Live device pair with non-zero link latency so both initiations cross in flight:
        // simultaneous initiations must converge and carry TCP traffic.
        let (dev_a, _acc_a, dev_b, mut acc_b, _pk_a, _pk_b) =
            spawn_in_memory_pair([0x44u8; 32], Duration::from_millis(10), false, true).await;
        tokio::join!(
            dev_a.handle.initiate_handshakes(),
            dev_b.handle.initiate_handshakes(),
        );

        let echo_task = tokio::spawn(async move {
            let mut flow = acc_b.tcp.recv().await.expect("accepted flow");
            let mut buf = [0u8; 16];
            let n = flow.stream.read(&mut buf).await.expect("read");
            flow.stream.write_all(&buf[..n]).await.expect("write");
            flow.stream.shutdown().await.expect("echo shutdown");
            let mut drain = [0u8; 16];
            let _ = flow.stream.read(&mut drain).await;
        });

        let mut cli = dev_a
            .handle
            .stack
            .dial_tcp(
                SocketAddr::from((Ipv4Addr::new(10, 0, 0, 2), 8080)),
                Duration::from_secs(5),
            )
            .await
            .expect("dial after simultaneous initiations");
        cli.write_all(b"crossing-ok").await.expect("cli write");
        let mut reply = [0u8; 11];
        cli.read_exact(&mut reply).await.expect("cli read");
        assert_eq!(&reply, b"crossing-ok");
        cli.shutdown().await.expect("cli shutdown");

        echo_task.await.expect("echo task");
        dev_a.stop().await;
        dev_b.stop().await;
    }
}
