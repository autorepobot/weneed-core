// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::*;
use std::collections::VecDeque;
use std::future::Future;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::pin::Pin;
use std::sync::Mutex;
use tokio::net::UdpSocket;
use weneed_config_adapter::{OutboundProtocolPlan, parse_native_config_json};
use weneed_platform_net::{
    PlatformAddressFamily, PlatformIoErrorKind, PlatformNetwork, PlatformNetworkCoverage,
    PlatformNetworkError, PlatformNetworkPurpose, PlatformPolicyError, PlatformSocketDescriptor,
    PlatformSocketKind, PlatformSocketPolicy, PlatformSocketRef,
};
use weneed_routing_core::{Destination, Host, Network};

use crate::dial_detour_hooks::{DetourBackend, DetourDialer, DetourHub};
use crate::native_socks_transport::NativeFuture;
use crate::shadowsocks_udp::{
    ServerUdpDecodeOutcome, decode_server_udp_packet, encode_server_udp_reply,
};
use crate::udp_hooks::{
    ProtocolUdpReader, ProtocolUdpWriter, UdpConnection, UdpDispatchError, UdpOpen, UdpReader,
    UdpWriter,
};

fn test_ss_none_plan(port: u16) -> NativeShadowsocksOutboundPlan {
    let json = format!(
        r#"{{
            "general": {{"schema": {{"major": 1, "minor": 0}}}},
            "inbound": [{{
                "tag": "in-socks",
                "protocol": "socks",
                "listen": {{"address": "127.0.0.1", "port": 1080}},
                "settings": {{"udpRelay": false}}
            }}],
            "outbound": [{{
                "tag": "ss-udp",
                "protocol": "shadowsocks",
                "server": {{"address": "127.0.0.1", "port": {port}}},
                "settings": {{"method": "none", "password": "", "udpRelay": true}}
            }}],
            "route": {{"final": "ss-udp"}}
        }}"#
    );
    let parsed = parse_native_config_json(&json).expect("parse Shadowsocks test plan");
    let OutboundProtocolPlan::Shadowsocks(plan) = parsed.outbounds()[0].protocol() else {
        panic!("expected Shadowsocks outbound plan");
    };
    plan.clone()
}

struct RejectV6UdpPolicy {
    attempts: Arc<Mutex<Vec<PlatformAddressFamily>>>,
}

impl PlatformSocketPolicy for RejectV6UdpPolicy {
    fn protect(
        &self,
        descriptor: PlatformSocketDescriptor,
        _socket: PlatformSocketRef<'_>,
    ) -> Result<(), PlatformPolicyError> {
        if descriptor.kind() == PlatformSocketKind::Udp {
            self.attempts
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .push(descriptor.family());
            if descriptor.family() == PlatformAddressFamily::Ipv6 {
                return Err(PlatformPolicyError::SourceAddressUnavailable);
            }
        }
        Ok(())
    }
}

async fn verify_ss_none_udp_roundtrip(
    live_server: &UdpSocket,
    target: &Destination,
    expected_request: &[u8],
    reply_payload: &[u8],
) {
    let mut buf = [0u8; 256];
    let (n, peer) =
        tokio::time::timeout(Duration::from_secs(3), live_server.recv_from(&mut buf))
            .await
            .expect("live SS server should receive packet before timeout")
            .expect("live SS server recv_from");
    let ServerUdpDecodeOutcome::SessionPacket {
        target: decoded_target,
        payload,
        ..
    } = decode_server_udp_packet(
        peer,
        &buf[..n],
        ShadowsocksMethod::None,
        &[],
        None,
        None,
        None,
        None,
        None,
        None,
        None,
    )
    .expect("decode SS UDP request")
    else {
        panic!("expected session packet");
    };
    assert_eq!(payload, expected_request);
    assert_eq!(decoded_target.destination.port(), target.port());

    let reply_wire = encode_server_udp_reply(
        ShadowsocksMethod::None,
        &[],
        [0u8; 8],
        None,
        target,
        reply_payload,
        None,
    )
    .expect("encode SS UDP reply");
    live_server
        .send_to(&reply_wire, peer)
        .await
        .expect("send SS UDP reply");
}

#[tokio::test]
async fn native_udp_slot_switches_socket_on_initial_local_unreachable_and_wakes_reader() {
    let initial_sink = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("bind initial sink UDP socket");
    let live_server = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("bind live Shadowsocks UDP server");
    let live_addr = live_server.local_addr().expect("live server local addr");

    let target = Destination::new(
        Network::Udp,
        Host::Ip(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 7))),
        53,
    );
    let plan = test_ss_none_plan(live_addr.port());
    let bloom = Arc::new(PingPongBloomFilter::new_client());
    let cancel = CancellationToken::new();

    let attempts = Arc::new(Mutex::new(Vec::new()));
    let platform = PlatformNetwork::new(
        Arc::new(RejectV6UdpPolicy {
            attempts: Arc::clone(&attempts),
        }),
        PlatformNetworkCoverage::all(),
    );
    let initial_socket = platform
        .connect_udp_with_lease(
            PlatformNetworkPurpose::FreedomUdp,
            initial_sink.local_addr().expect("sink local addr"),
            None,
            Instant::now() + Duration::from_secs(5),
            &cancel,
            None,
        )
        .expect("connect initial UDP socket");

    let unreachable_v6: SocketAddr = "[2001:db8::9]:8388".parse().expect("valid v6");
    let failover = ShadowsocksNativeUdpFailover {
        platform: platform.clone(),
        remaining: VecDeque::from([(unreachable_v6, None), (live_addr, None)]),
        scope: None,
        cancel: cancel.clone(),
    };
    let slot = Arc::new(NativeUdpSocketSlot::new(initial_socket, Some(failover)));
    let socket_rx = slot.subscribe();
    let state = Arc::new(tokio::sync::Mutex::new(
        ShadowsocksUdpClientState::new(
            plan.method(),
            plan.psk_chain().to_vec(),
            Arc::clone(&bloom),
            None,
        )
        .expect("init SS client UDP state"),
    ));
    let mut reader = ShadowsocksUdpReader::Native {
        _slot: Arc::clone(&slot),
        socket_rx,
        state: Arc::clone(&state),
        guard: ShadowsocksUdpReplyGuard::new(target.clone()),
    };

    // Spawn reader concurrently so it parks on the initial socket before failover swaps it.
    let recv_task = tokio::spawn(async move { reader.recv().await });
    tokio::task::yield_now().await;

    let wire = {
        let mut st = state.lock().await;
        st.encode_packet(&target, b"hello-failover")
            .expect("encode SS UDP packet")
    };
    let failover_state = {
        let mut guard = slot.failover.lock().await;
        guard.take().expect("failover state must be present")
    };
    slot.failover_initial_send(
        failover_state,
        &wire,
        io::Error::from(io::ErrorKind::NetworkUnreachable),
    )
    .await
    .expect("initial-send failover must skip unreachable v6 and send to live v4 server");

    verify_ss_none_udp_roundtrip(&live_server, &target, b"hello-failover", b"reply-from-v4").await;

    let received = tokio::time::timeout(Duration::from_secs(3), recv_task)
        .await
        .expect("reader should wake on socket swap and receive reply")
        .expect("join reader task")
        .expect("reader recv succeeded");
    assert_eq!(received, b"reply-from-v4");
}

struct MockDetourUdpReader {
    rx: mpsc::Receiver<Vec<u8>>,
    recv_calls: Option<Arc<std::sync::atomic::AtomicUsize>>,
}

impl MockDetourUdpReader {
    fn new(rx: mpsc::Receiver<Vec<u8>>) -> Self {
        Self {
            rx,
            recv_calls: None,
        }
    }
}

impl ProtocolUdpReader for MockDetourUdpReader {
    fn recv(&mut self) -> NativeFuture<'_, Result<Vec<u8>, UdpDispatchError>> {
        if let Some(calls) = &self.recv_calls {
            calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        }
        Box::pin(async move {
            self.rx
                .recv()
                .await
                .ok_or(UdpDispatchError::Io(io::ErrorKind::UnexpectedEof))
        })
    }
}

struct MockDetourUdpWriter {
    send_err: Option<UdpDispatchError>,
    echo_tx: Option<mpsc::Sender<Vec<u8>>>,
    sent_packets: Arc<Mutex<Vec<Vec<u8>>>>,
}

impl ProtocolUdpWriter for MockDetourUdpWriter {
    fn send<'a>(&'a mut self, payload: &'a [u8]) -> NativeFuture<'a, Result<(), UdpDispatchError>> {
        Box::pin(async move {
            if let Some(err) = self.send_err.clone() {
                return Err(err);
            }
            self.sent_packets
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .push(payload.to_vec());
            if let Some(tx) = &self.echo_tx {
                tx.send(payload.to_vec())
                    .await
                    .map_err(|_| UdpDispatchError::Io(io::ErrorKind::BrokenPipe))?;
            }
            Ok(())
        })
    }

    fn finish(&mut self) -> NativeFuture<'_, Result<(), UdpDispatchError>> {
        Box::pin(async { Ok(()) })
    }

    fn close(&mut self) -> NativeFuture<'_, Result<(), UdpDispatchError>> {
        Box::pin(async { Ok(()) })
    }
}

struct MockDetourBackend {
    fail_open_ip: IpAddr,
    live_ip: IpAddr,
    opened_targets: Arc<Mutex<Vec<Destination>>>,
    sent_packets: Arc<Mutex<Vec<Vec<u8>>>>,
}

impl DetourBackend for MockDetourBackend {
    fn connect_tcp<'a>(
        &'a self,
        _outbound_index: usize,
        _target: SocketAddr,
        _deadline: Instant,
        _cancel: CancellationToken,
    ) -> Pin<
        Box<
            dyn Future<Output = Result<tokio::net::TcpStream, PlatformNetworkError>>
                + Send
                + 'a,
        >,
    > {
        Box::pin(async { Err(PlatformNetworkError::PurposeKindMismatch) })
    }

    fn open_udp<'a>(
        &'a self,
        outbound_index: usize,
        target: Destination,
        _deadline: Instant,
        _cancel: CancellationToken,
    ) -> Pin<Box<dyn Future<Output = Result<UdpOpen, PlatformNetworkError>> + Send + 'a>> {
        Box::pin(async move {
            self.opened_targets
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .push(target.clone());
            if target.host() == &Host::Ip(self.fail_open_ip) {
                return Err(PlatformNetworkError::Connect {
                    kind: PlatformIoErrorKind::HostUnreachable,
                });
            }
            if target.host() == &Host::Ip(self.live_ip) {
                let (tx, rx) = mpsc::channel(4);
                let conn = UdpConnection::from_parts(
                    Box::new(MockDetourUdpReader::new(rx)),
                    Box::new(MockDetourUdpWriter {
                        send_err: None,
                        echo_tx: Some(tx),
                        sent_packets: Arc::clone(&self.sent_packets),
                    }),
                    None,
                    #[cfg(feature = "transport-mkcp")]
                    None,
                );
                return Ok(UdpOpen {
                    outbound_index,
                    connection: Some(conn),
                    stream: None,
                    udp_timeout_secs_override: None,
                });
            }
            Err(PlatformNetworkError::Connect {
                kind: PlatformIoErrorKind::ConnectionRefused,
            })
        })
    }
}

#[tokio::test]
async fn detour_native_udp_failover_advances_on_initial_send_unreachable_and_swaps_reader() {
    let fail_open_v6: SocketAddr = "[2001:db8::2]:8388".parse().expect("valid v6");
    let live_v4: SocketAddr = "127.0.0.1:8388".parse().expect("valid v4");
    let opened_targets = Arc::new(Mutex::new(Vec::new()));
    let sent_packets = Arc::new(Mutex::new(Vec::new()));

    let hub = DetourHub::new();
    let backend: Arc<dyn DetourBackend> = Arc::new(MockDetourBackend {
        fail_open_ip: fail_open_v6.ip(),
        live_ip: live_v4.ip(),
        opened_targets: Arc::clone(&opened_targets),
        sent_packets: Arc::clone(&sent_packets),
    });
    hub.install(&backend);
    let detour = DetourDialer::new(0, Arc::clone(&hub));

    let (_unused_tx, initial_rx) = mpsc::channel(1);
    let initial_reader = UdpReader::new(Box::new(MockDetourUdpReader::new(initial_rx)));
    let initial_writer = UdpWriter::new(Box::new(MockDetourUdpWriter {
        send_err: Some(UdpDispatchError::Io(io::ErrorKind::NetworkUnreachable)),
        echo_tx: None,
        sent_packets: Arc::clone(&sent_packets),
    }));

    let target = Destination::new(
        Network::Udp,
        Host::Ip(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 9))),
        53,
    );
    let plan = test_ss_none_plan(8388);
    let bloom = Arc::new(PingPongBloomFilter::new_client());
    let cancel = CancellationToken::new();

    let (mut reader, mut writer) = build_detour_native_udp_pair_with_failover(
        initial_reader,
        initial_writer,
        None,
        Some(ShadowsocksDetourUdpFailover {
            detour: detour.clone(),
            remaining: VecDeque::from([fail_open_v6, live_v4]),
            cancel: cancel.clone(),
        }),
        &plan,
        target.clone(),
        Arc::clone(&bloom),
        None,
    )
    .expect("build detour SS UDP pair with failover");

    let recv_task = tokio::spawn(async move { reader.recv().await });
    tokio::task::yield_now().await;

    writer
        .send(b"detour-failover-ping")
        .await
        .expect("detour initial-send failover should succeed on live_v4");

    let reply = tokio::time::timeout(Duration::from_secs(3), recv_task)
        .await
        .expect("detour reader should swap and receive reply before timeout")
        .expect("join detour reader task")
        .expect("detour reader recv succeeded");
    assert_eq!(reply, b"detour-failover-ping");

    let opened = opened_targets
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .clone();
    assert_eq!(opened.len(), 2);
    assert_eq!(opened[0].host(), &Host::Ip(fail_open_v6.ip()));
    assert_eq!(opened[1].host(), &Host::Ip(live_v4.ip()));

    // Negative: non-local-unreachable error (ConnectionReset) must NOT fail over.
    let (_tx2, rx2) = mpsc::channel(1);
    let (_r2, mut w2) = build_detour_native_udp_pair_with_failover(
        UdpReader::new(Box::new(MockDetourUdpReader::new(rx2))),
        UdpWriter::new(Box::new(MockDetourUdpWriter {
            send_err: Some(UdpDispatchError::Io(io::ErrorKind::ConnectionReset)),
            echo_tx: None,
            sent_packets: Arc::clone(&sent_packets),
        })),
        None,
        Some(ShadowsocksDetourUdpFailover {
            detour,
            remaining: VecDeque::from([live_v4]),
            cancel,
        }),
        &plan,
        target,
        bloom,
        None,
    )
    .expect("build negative detour SS UDP pair");
    let err = w2
        .send(b"must-not-failover")
        .await
        .expect_err("ConnectionReset must not trigger local-unreachable failover");
    assert_eq!(err.kind(), io::ErrorKind::ConnectionReset);
    assert_eq!(
        opened_targets
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .len(),
        2,
        "must not open additional detour candidates after non-unreachable error"
    );
}

#[tokio::test]
async fn detour_native_udp_candidate_zero_success_disarms_failover_without_cancelling_recv() {
    use std::sync::atomic::{AtomicUsize, Ordering};

    // Verify wrapped Selected/Dispatch(Platform) local-unreachable classification.
    let wrapped_unreachable = UdpDispatchError::Selected {
        index: 0,
        error: Box::new(UdpDispatchError::Dispatch(crate::TcpDispatchError::Platform(
            PlatformNetworkError::Connect {
                kind: PlatformIoErrorKind::NetworkUnreachable,
            },
        ))),
    };
    assert!(is_local_unreachable_tun_udp_error(&wrapped_unreachable));
    let wrapped_denied = UdpDispatchError::Selected {
        index: 0,
        error: Box::new(UdpDispatchError::Dispatch(crate::TcpDispatchError::Platform(
            PlatformNetworkError::PolicyDenied {
                reason: PlatformPolicyError::Denied,
            },
        ))),
    };
    assert!(!is_local_unreachable_tun_udp_error(&wrapped_denied));

    // When candidate 0 succeeds and drops `failover` (`swap_tx`), an in-flight `reader.recv()`
    // must continue to completion without being cancelled or restarted.
    let live_v4: SocketAddr = "127.0.0.1:8388".parse().expect("valid v4");
    let hub = DetourHub::new();
    let detour = DetourDialer::new(0, hub);
    let (echo_tx, initial_rx) = mpsc::channel(4);
    let recv_calls = Arc::new(AtomicUsize::new(0));
    let sent_packets = Arc::new(Mutex::new(Vec::new()));
    let initial_reader = UdpReader::new(Box::new(MockDetourUdpReader {
        rx: initial_rx,
        recv_calls: Some(Arc::clone(&recv_calls)),
    }));
    let initial_writer = UdpWriter::new(Box::new(MockDetourUdpWriter {
        send_err: None,
        echo_tx: Some(echo_tx),
        sent_packets,
    }));

    let target = Destination::new(
        Network::Udp,
        Host::Ip(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 21))),
        53,
    );
    let plan = test_ss_none_plan(8388);
    let bloom = Arc::new(PingPongBloomFilter::new_client());
    let (mut reader, mut writer) = build_detour_native_udp_pair_with_failover(
        initial_reader,
        initial_writer,
        None,
        Some(ShadowsocksDetourUdpFailover {
            detour,
            remaining: VecDeque::from([live_v4]),
            cancel: CancellationToken::new(),
        }),
        &plan,
        target,
        bloom,
        None,
    )
    .expect("build detour SS UDP pair");

    let recv_task = tokio::spawn(async move { reader.recv().await });
    while recv_calls.load(Ordering::SeqCst) == 0 {
        tokio::task::yield_now().await;
    }

    writer
        .send(b"cand0-ok")
        .await
        .expect("candidate 0 send succeeds and disarms failover");
    let reply = tokio::time::timeout(Duration::from_secs(3), recv_task)
        .await
        .expect("in-flight recv must complete before timeout")
        .expect("join recv task")
        .expect("recv succeeded");
    assert_eq!(reply, b"cand0-ok");
    assert_eq!(
        recv_calls.load(Ordering::SeqCst),
        1,
        "dropping swap_tx on candidate-0 success must never cancel or restart in-flight recv()"
    );
}
