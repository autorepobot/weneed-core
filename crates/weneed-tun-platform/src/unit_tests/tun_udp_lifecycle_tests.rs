// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Faults are injected at the same owned dispatcher boundary used in production.
use super::super::{UdpState, report, snapshot};
use super::*;
use crate::native_socks_transport::NativeFuture;
use weneed_protocols::udp_hooks::{UdpDispatchError, UdpOpen};
use std::sync::atomic::{AtomicUsize, Ordering};
use tokio::task::JoinSet;
use weneed_tun_tcp::test_support::encode_udp_packet;
use weneed_tun_tcp::{MemoryPacketIo, PacketIo, TunTcpConfig, TunUdpPacketConfig, UdpDatagram};

#[path = "tun_udp_resource_tests.rs"]
mod resource_tests;

#[test]
fn nat_idle_deadline_disables_zero_and_handles_unrepresentable_intervals() {
    let now = tokio::time::Instant::now();
    assert_eq!(idle_deadline(now, Duration::ZERO), None);
    let interval = Duration::from_secs(30);
    assert_eq!(idle_deadline(now, interval), now.checked_add(interval));
    assert_eq!(idle_deadline(now, Duration::from_secs(u64::MAX)), None);
}

fn outgoing_queue() -> (weneed_tun_tcp::TunTcpHandle, TunUdpSender) {
    let (io, _peer) = MemoryPacketIo::pair(1500, 8).unwrap();
    let (stack, _tcp, port) =
        weneed_tun_tcp::spawn_with_udp(io, TunTcpConfig::default(), TunUdpPacketConfig::default())
            .unwrap();
    (stack, port.outgoing)
}

struct OpeningGuard(Arc<AtomicUsize>);
impl Drop for OpeningGuard {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}
struct Opening {
    live: Arc<AtomicUsize>,
    panic: bool,
}
impl UdpDispatcher for Opening {
    fn open_destination<'a>(
        &'a self,
        _req: weneed_protocols::udp_hooks::UdpDestinationOpenRequest<'a>,
        _: &'a CancellationToken,
    ) -> NativeFuture<'a, Result<UdpOpen, UdpDispatchError>> {
        Box::pin(async move {
            self.live.fetch_add(1, Ordering::SeqCst);
            let _guard = OpeningGuard(self.live.clone());
            assert!(!self.panic, "controlled UDP opening panic");
            std::future::pending().await
        })
    }
}

async fn fault(panic: bool) {
    tokio::time::timeout(Duration::from_secs(5), async {
        let (io, mut peer) = MemoryPacketIo::pair(1500, 8).unwrap();
        let (stack, tcp, port) = weneed_tun_tcp::spawn_with_udp(
            io,
            TunTcpConfig::default(),
            TunUdpPacketConfig::default(),
        )
        .unwrap();
        let state = Arc::new(Mutex::new(UdpState::default()));
        let live = Arc::new(AtomicUsize::new(0));
        let stop = CancellationToken::new();
        let task = tokio::spawn(run_with_dns_inbound_and_nat(TunUdpSupervisorArgs {
            port,
            dispatcher: Arc::new(Opening {
                live: live.clone(),
                panic,
            }),
            authority: crate::NetworkAuthority::default(),
            config: TunUdpConfig {
                session_queue_capacity: 1,
                ..Default::default()
            },
            mtu: 1500,
            establishment_timeout: Duration::from_secs(5),
            shutdown_timeout: Duration::from_secs(1),
            stop: stop.clone(),
            state: state.clone(),
            dns: None,
            inbound: None,
            nat: None,
            resource_budgets: None,
        }));
        let datagram = UdpDatagram {
            source: "198.18.6.1:26001".parse().unwrap(),
            destination: "127.0.0.1:9".parse().unwrap(),
            payload: vec![0x7a; 1472],
        };
        peer.try_send(&encode_udp_packet(&datagram, 1500).unwrap())
            .unwrap();
        if panic {
            while snapshot(&state).task_panics != 1 {
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        } else {
            while live.load(Ordering::SeqCst) != 1 {
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
            assert_eq!(snapshot(&state).queued_bytes, 1472);
            for _ in 0..4 {
                peer.try_send(&encode_udp_packet(&datagram, 1500).unwrap())
                    .unwrap();
            }
            while snapshot(&state).capacity_drops == 0 {
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
            assert_eq!(
                snapshot(&state).queued_datagrams,
                1,
                "pending open does not drain its bounded queue"
            );
        }
        stop.cancel();
        task.await.unwrap();
        drop(tcp);
        let packet = stack.stop().await.unwrap();
        assert_eq!(packet.snapshot.udp_queued_ingress, 0);
        assert_eq!(live.load(Ordering::SeqCst), 0, "opening future destroyed");
        let report = report(&state, false, false);
        assert_eq!(report.snapshot.active_sessions, 0);
        assert_eq!(report.snapshot.active_sockets, 0);
        assert_eq!(report.snapshot.queued_datagrams, 0);
        assert_eq!(report.snapshot.queued_bytes, 0);
        assert_eq!(report.snapshot.tasks_started, 1);
        assert_eq!(report.snapshot.tasks_finished, 1);
        assert_eq!(report.snapshot.tasks_joined, 1);
        assert_eq!(report.clean(), !panic);
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn udp_session_queue_pressure_and_stop_destroy_pending_open_and_payload_then_join() {
    fault(false).await;
}
#[tokio::test]
async fn udp_session_panic_reclaims_buffers_joins_and_records_unclean() {
    fault(true).await;
}

struct Direct(crate::PlatformNetwork);
impl UdpDispatcher for Direct {
    fn open_destination<'a>(
        &'a self,
        req: weneed_protocols::udp_hooks::UdpDestinationOpenRequest<'a>,
        cancel: &'a CancellationToken,
    ) -> NativeFuture<'a, Result<UdpOpen, UdpDispatchError>> {
        Box::pin(async move {
            let deadline = req.deadline;
            let weneed_protocols::udp_hooks::UdpDestinationOrigin::Packet(target) = req.origin
            else {
                return Err(UdpDispatchError::Unsupported);
            };
            let socket = self
                .0
                .connect_udp_with_lease(
                    crate::PlatformNetworkPurpose::FreedomUdp,
                    target,
                    None,
                    deadline,
                    cancel,
                    None,
                )
                .map_err(UdpDispatchError::Platform)?;
            Ok(UdpOpen {
                outbound_index: 0,
                stream: None,
                connection: Some(weneed_protocols::udp_association::direct_leased_udp_connection(
                    Arc::new(socket),
                )),
                udp_timeout_secs_override: None,
            })
        })
    }
}

#[tokio::test]
async fn udp_global_response_queue_pressure_drops_without_blocking_stop() {
    tokio::time::timeout(Duration::from_secs(5), async {
        let target = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let destination = match target.local_addr().unwrap() {
            std::net::SocketAddr::V4(value) => value,
            std::net::SocketAddr::V6(_) => panic!("IPv4 fixture"),
        };
        let echo = tokio::spawn(async move {
            let mut bytes = [0; 1500];
            for _ in 0..2 {
                let (count, peer) = target.recv_from(&mut bytes).await.unwrap();
                target.send_to(&bytes[..count], peer).await.unwrap();
            }
        });
        let state = Arc::new(Mutex::new(UdpState::default()));
        let network = crate::PlatformNetwork::new(
            Arc::new(crate::AllowAllSocketPolicy),
            crate::PlatformNetworkCoverage::all(),
        );
        let authority = network.network_authority().clone();
        let dispatcher: Arc<dyn UdpDispatcher> = Arc::new(Direct(network));
        let stop = CancellationToken::new();
        let (replies, receiver) = mpsc::channel(1);
        let mut tasks = JoinSet::new();
        let mut inputs = Vec::new();
        let (stack, outgoing) = outgoing_queue();
        for id in 1..=2 {
            let source: std::net::SocketAddr = format!("198.18.6.{id}:26002").parse().unwrap();
            let (sender, incoming) = mpsc::channel(1);
            sender
                .try_send(NatDatagram {
                    route: None,
                    destination: destination.into(),
                    payload: Payload::new(vec![u8::try_from(id).unwrap()], &state),
                })
                .unwrap_or_else(|_| panic!("fixture queue"));
            update(&state, |s| {
                s.snapshot.active_sessions += 1;
                s.snapshot.tasks_started += 1;
            });
            tasks.spawn(nat_session(NatSessionArgs {
                route: None,
                id,
                nat_key: NatSessionKey::Connected(source, destination.into()),
                initial_target: destination.into(),
                outgoing: outgoing.clone(),
                resource_budgets: None,
                initial_payload: vec![u8::try_from(id).unwrap()],
                initial_dscp: None,
                incoming,
                replies: replies.clone(),
                dispatcher: dispatcher.clone(),
                idle_timeout: Duration::from_secs(5),
                establishment_timeout: Duration::from_secs(5),
                max_payload: 1472,
                stop: stop.clone(),
                state: state.clone(),
                guard: SessionGuard {
                    state: state.clone(),
                    _permit: None,
                },
                dns: None,
                inbound: None,
            }));
            // Keep the input open until both responses compete for the single
            // unconsumed slot; otherwise normal sender-close ends the owner.
            inputs.push(sender);
        }
        while snapshot(&state).response_drops == 0 {
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
        assert_eq!(snapshot(&state).received_datagrams, 2);
        stop.cancel();
        drop(inputs);
        drop(receiver);
        drop(replies);
        let mut sessions = BTreeMap::new();
        while let Some(result) = tasks.join_next().await {
            joined_nat(result, &mut sessions, &mut UdpIngressTable::default(), &state);
        }
        echo.await.unwrap();
        stack.stop().await.unwrap();
        let report = report(&state, false, false);
        assert!(report.clean(), "{report:#?}");
        assert_eq!(authority.snapshot().active_leases, 0);
    })
    .await
    .unwrap();
}

#[tokio::test]
#[allow(
    clippy::too_many_lines,
    reason = "Exercise positive, unlimited and inherited idle timeouts on a connected socket"
)]
async fn connected_udp_session_applies_route_udp_timeout_override_and_zero_unlimited() {
    struct OverrideDispatcher(Option<u64>);

    impl UdpDispatcher for OverrideDispatcher {
        fn open_destination<'a>(
            &'a self,
            _req: weneed_protocols::udp_hooks::UdpDestinationOpenRequest<'a>,
            _cancel: &'a CancellationToken,
        ) -> NativeFuture<'a, Result<UdpOpen, UdpDispatchError>> {
            let override_secs = self.0;
            Box::pin(async move {
                let (up_tx, mut up_rx) = mpsc::channel::<Vec<u8>>(4);
                let (dn_tx, dn_rx) = mpsc::channel::<Vec<u8>>(4);
                tokio::spawn(async move {
                    let _keep_downlink = dn_tx;
                    while up_rx.recv().await.is_some() {}
                });
                Ok(UdpOpen {
                    outbound_index: 0,
                    connection: Some(weneed_protocols::udp_hooks::UdpConnection::from_channel(
                        dn_rx, up_tx,
                    )),
                    stream: None,
                    udp_timeout_secs_override: override_secs,
                })
            })
        }
    }

    let src: std::net::SocketAddr = "198.18.6.10:40001".parse().unwrap();
    let dst: std::net::SocketAddr = "203.0.113.10:53".parse().unwrap();

    let (stack, outgoing) = outgoing_queue();
    // Positive: route override Some(1) shortens a 30s base idle_timeout to ~1s.
    let state1 = Arc::new(Mutex::new(UdpState::default()));
    update(&state1, |s| {
        s.snapshot.active_sessions += 1;
        s.snapshot.tasks_started += 1;
    });
    let (replies1, _rx1) = mpsc::channel(4);
    let (_in_tx1, in_rx1) = mpsc::channel(4);
    let stop1 = CancellationToken::new();
    let started1 = Instant::now();
    let (_, rec1) = nat_session(NatSessionArgs {
        route: None,
        id: 1,
        nat_key: NatSessionKey::Connected(src, dst),
        initial_target: dst,
        outgoing: outgoing.clone(),
        resource_budgets: None,
        initial_payload: b"hi".to_vec(),
        initial_dscp: None,
        incoming: in_rx1,
        replies: replies1,
        dispatcher: Arc::new(OverrideDispatcher(Some(1))),
        idle_timeout: Duration::from_secs(30),
        establishment_timeout: Duration::from_secs(5),
        max_payload: 1472,
        stop: stop1,
        state: state1.clone(),
        guard: SessionGuard {
            state: state1,
            _permit: None,
        },
        dns: None,
        inbound: None,
    })
    .await;
    assert_eq!(rec1.end, TunUdpEnd::Idle);
    assert!(
        started1.elapsed() >= Duration::from_millis(850)
            && started1.elapsed() < Duration::from_secs(3),
        "expected ~1s route udpTimeoutSecs override, elapsed={:?}",
        started1.elapsed()
    );

    // 2. Positive (0 = unlimited): route override Some(0) disables short 100ms base idle_timeout.
    let state2 = Arc::new(Mutex::new(UdpState::default()));
    update(&state2, |s| {
        s.snapshot.active_sessions += 1;
        s.snapshot.tasks_started += 1;
    });
    let (replies2, _rx2) = mpsc::channel(4);
    let (_in_tx2, in_rx2) = mpsc::channel(4);
    let stop2 = CancellationToken::new();
    let stop2_trigger = stop2.clone();
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(320)).await;
        stop2_trigger.cancel();
    });
    let started2 = Instant::now();
    let (_, rec2) = nat_session(NatSessionArgs {
        route: None,
        id: 2,
        nat_key: NatSessionKey::Connected(src, dst),
        initial_target: dst,
        outgoing: outgoing.clone(),
        resource_budgets: None,
        initial_payload: b"hi".to_vec(),
        initial_dscp: None,
        incoming: in_rx2,
        replies: replies2,
        dispatcher: Arc::new(OverrideDispatcher(Some(0))),
        idle_timeout: Duration::from_millis(100),
        establishment_timeout: Duration::from_secs(5),
        max_payload: 1472,
        stop: stop2,
        state: state2.clone(),
        guard: SessionGuard {
            state: state2,
            _permit: None,
        },
        dns: None,
        inbound: None,
    })
    .await;
    assert_ne!(rec2.end, TunUdpEnd::Idle);
    assert!(
        started2.elapsed() >= Duration::from_millis(280),
        "Some(0) unlimited override must survive past 100ms base idle timeout, elapsed={:?}",
        started2.elapsed()
    );

    // 3. Negative (None): falls back to base idle_timeout (120ms).
    let state3 = Arc::new(Mutex::new(UdpState::default()));
    update(&state3, |s| {
        s.snapshot.active_sessions += 1;
        s.snapshot.tasks_started += 1;
    });
    let (replies3, _rx3) = mpsc::channel(4);
    let (_in_tx3, in_rx3) = mpsc::channel(4);
    let stop3 = CancellationToken::new();
    let started3 = Instant::now();
    let (_, rec3) = nat_session(NatSessionArgs {
        route: None,
        id: 3,
        nat_key: NatSessionKey::Connected(src, dst),
        initial_target: dst,
        outgoing: outgoing.clone(),
        resource_budgets: None,
        initial_payload: b"hi".to_vec(),
        initial_dscp: None,
        incoming: in_rx3,
        replies: replies3,
        dispatcher: Arc::new(OverrideDispatcher(None)),
        idle_timeout: Duration::from_millis(120),
        establishment_timeout: Duration::from_secs(5),
        max_payload: 1472,
        stop: stop3,
        state: state3.clone(),
        guard: SessionGuard {
            state: state3,
            _permit: None,
        },
        dns: None,
        inbound: None,
    })
    .await;
    assert_eq!(rec3.end, TunUdpEnd::Idle);
    assert!(started3.elapsed() < Duration::from_secs(2));
    stack.stop().await.unwrap();
}

#[tokio::test]
async fn connected_udp_preserves_both_endpoints_across_interleaved_replies() {
    tokio::time::timeout(Duration::from_secs(10), async {
        let (io, mut peer) = MemoryPacketIo::pair(1500, 16).unwrap();
        let (stack, tcp, port) = weneed_tun_tcp::spawn_with_udp(
            io,
            TunTcpConfig::default(),
            TunUdpPacketConfig::default(),
        )
        .unwrap();
        let state = Arc::new(Mutex::new(UdpState::default()));
        let stop = CancellationToken::new();
        let network = crate::PlatformNetwork::new(
            Arc::new(crate::AllowAllSocketPolicy),
            crate::PlatformNetworkCoverage::all(),
        );
        let authority = network.network_authority().clone();
        let task = tokio::spawn(run_with_dns_inbound_and_nat(TunUdpSupervisorArgs {
            port,
            dispatcher: Arc::new(Direct(network)),
            authority: authority.clone(),
            config: TunUdpConfig {
                max_sessions: 3,
                ..Default::default()
            },
            mtu: 1500,
            establishment_timeout: Duration::from_secs(5),
            shutdown_timeout: Duration::from_secs(2),
            stop: stop.clone(),
            state: state.clone(),
            dns: None,
            inbound: None,
            nat: None,
            resource_budgets: None,
        }));
        let first = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let second = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let a: SocketAddr = "198.18.6.1:40000".parse().unwrap();
        let b: SocketAddr = "198.18.6.2:40000".parse().unwrap();
        let mut expected = BTreeMap::new();
        for (source, socket, tag) in [
            (a, &first, 1),
            (a, &second, 2),
            (b, &first, 3),
            (a, &first, 4),
        ] {
            let destination = socket.local_addr().unwrap();
            expected.insert(tag, (destination, source));
            let packet = UdpDatagram {
                source,
                destination,
                payload: vec![tag],
            };
            peer.try_send(&encode_udp_packet(&packet, 1500).unwrap())
                .unwrap();
        }
        let mut addresses = BTreeMap::new();
        for socket in [&second, &first, &first, &first] {
            let mut buf = [0; 2];
            let (len, remote) = socket.recv_from(&mut buf).await.unwrap();
            assert_eq!(len, 1);
            addresses.insert(buf[0], remote);
            socket.send_to(&buf[..len], remote).await.unwrap();
        }
        assert_eq!(addresses[&1], addresses[&4]);
        assert_ne!(addresses[&1], addresses[&3]);
        while !expected.is_empty() {
            if let Some(bytes) = peer.try_recv().unwrap() {
                let packet = weneed_tun_tcp::test_support::decode_udp_packet(&bytes, 1500).unwrap();
                assert_eq!(
                    expected.remove(&packet.payload[0]),
                    Some((packet.source, packet.destination))
                );
            } else {
                tokio::task::yield_now().await;
            }
        }
        stop.cancel();
        task.await.unwrap();
        drop(tcp);
        stack.stop().await.unwrap();
        let report = report(&state, false, false);
        assert!(report.clean(), "{report:?}");
        assert_eq!(report.snapshot.tasks_started, 3);
        assert_eq!(report.snapshot.capacity_drops, 0);
        assert_eq!(report.snapshot.received_datagrams, 4);
        assert_eq!(authority.snapshot().active_leases, 0);
    })
    .await
    .unwrap();
}
