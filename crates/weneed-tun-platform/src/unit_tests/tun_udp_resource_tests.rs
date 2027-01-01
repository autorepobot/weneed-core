// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::*;
use crate::connection_budget::CoreResourceBudgets;
use weneed_config_adapter::GeneralLimits;
use weneed_protocols::udp_hooks::{
    ProtocolFullConeReader, ProtocolFullConeWriter, UdpDestinationOpenRequest,
    UdpFullConeOpenRequest,
};

const BOUND: Duration = Duration::from_secs(30);

fn one_session() -> Arc<CoreResourceBudgets> {
    CoreResourceBudgets::from_limits(GeneralLimits {
        max_udp_sessions: 1,
        max_udp_destinations_per_session: 1,
        ..GeneralLimits::default()
    })
}

async fn wait_until(state: &SharedState, done: impl Fn() -> bool) {
    tokio::time::timeout(BOUND, async {
        while !done() {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap_or_else(|_| panic!("UDP state did not converge: {:?}", snapshot(state)));
}

#[tokio::test]
async fn global_udp_budget_applies_even_when_local_sessions_are_unlimited() {
    let budgets = one_session();
    for nat in [None, Some(TunUdpNatRuntimeConfig::default())] {
        let (io, mut peer) = MemoryPacketIo::pair(1500, 8).expect("memory pair");
        let (stack, _tcp, port) = weneed_tun_tcp::spawn_with_udp(
            io,
            TunTcpConfig::default(),
            TunUdpPacketConfig::default(),
        )
        .expect("in-memory stack");
        let state = Arc::new(Mutex::new(UdpState::default()));
        let live = Arc::new(AtomicUsize::new(0));
        let stop = CancellationToken::new();
        let held = budgets
            .reserve_udp_session()
            .expect("other inbound owns the only slot");
        let task = tokio::spawn(run_with_dns_inbound_and_nat(TunUdpSupervisorArgs {
            port,
            dispatcher: Arc::new(Opening {
                live: Arc::clone(&live),
                panic: false,
            }),
            authority: crate::NetworkAuthority::default(),
            config: TunUdpConfig {
                max_sessions: 0,
                ..TunUdpConfig::default()
            },
            mtu: 1500,
            establishment_timeout: Duration::from_secs(120),
            shutdown_timeout: BOUND,
            stop: stop.clone(),
            state: Arc::clone(&state),
            dns: None,
            inbound: None,
            nat,
            resource_budgets: Some(Arc::clone(&budgets)),
        }));
        let packet = |port| {
            encode_udp_packet(
                &UdpDatagram {
                    source: SocketAddr::from(([198, 18, 6, 1], port)),
                    destination: SocketAddr::from(([203, 0, 113, 10], 53)),
                    payload: vec![1; 32],
                },
                1500,
            )
            .expect("encode simulated packet")
        };
        peer.try_send(&packet(10001))
            .expect("submit over global limit");
        wait_until(&state, || snapshot(&state).capacity_drops == 1).await;
        assert_eq!(snapshot(&state).tasks_started, 0);
        drop(held);
        peer.try_send(&packet(10001))
            .expect("submit admitted packet");
        wait_until(&state, || live.load(Ordering::SeqCst) == 1).await;
        assert!(budgets.reserve_udp_session().is_none());
        peer.try_send(&packet(10002))
            .expect("second simulated client");
        wait_until(&state, || snapshot(&state).capacity_drops == 2).await;
        assert_eq!(snapshot(&state).queued_bytes, 32);
        stop.cancel();
        tokio::time::timeout(BOUND, task)
            .await
            .expect("UDP drain")
            .expect("UDP owner");
        let terminal = report(&state, false, false);
        assert!(terminal.clean(), "{terminal:?}");
        assert_eq!(terminal.snapshot.tasks_joined, 1);
        assert_eq!(live.load(Ordering::SeqCst), 0);
        assert!(budgets.reserve_udp_session().is_some());
        stack.stop().await.expect("stop memory stack");
    }
}

#[derive(Clone)]
struct FailingClose {
    budgets: Arc<CoreResourceBudgets>,
    read_failure: bool,
    delivered: mpsc::Sender<(SocketAddr, Vec<u8>)>,
}

impl ProtocolFullConeReader for FailingClose {
    fn recv_from(&mut self) -> NativeFuture<'_, Result<UdpFullConePacket, UdpDispatchError>> {
        if self.read_failure {
            return Box::pin(async {
                Err(UdpDispatchError::Io(std::io::ErrorKind::ConnectionReset))
            });
        }
        Box::pin(std::future::pending())
    }
}

impl ProtocolFullConeWriter for FailingClose {
    fn send_to<'a>(
        &'a mut self,
        bytes: &'a [u8],
        destination: SocketAddr,
    ) -> NativeFuture<'a, Result<(), UdpDispatchError>> {
        Box::pin(async move {
            self.delivered
                .try_send((destination, bytes.to_vec()))
                .expect("delivery receipt");
            Ok(())
        })
    }

    fn close(&mut self) -> NativeFuture<'_, Result<(), UdpDispatchError>> {
        assert!(
            self.budgets.reserve_udp_session().is_none(),
            "released before close"
        );
        Box::pin(async { Err(UdpDispatchError::Io(std::io::ErrorKind::BrokenPipe)) })
    }

    fn as_any(&self) -> &dyn std::any::Any {
        self
    }
}

impl UdpDispatcher for FailingClose {
    fn open_destination<'a>(
        &'a self,
        _: UdpDestinationOpenRequest<'a>,
        _: &'a CancellationToken,
    ) -> NativeFuture<'a, Result<UdpOpen, UdpDispatchError>> {
        panic!("mapped session must open an association")
    }

    fn open_full_cone_udp<'a>(
        &'a self,
        _: Arc<dyn UdpDispatcher>,
        _: UdpFullConeOpenRequest<'a>,
        _: &'a CancellationToken,
    ) -> NativeFuture<'a, Result<UdpFullConeOpen, UdpDispatchError>> {
        Box::pin(async move {
            Ok(UdpFullConeOpen {
                reader: UdpFullConeReader::new(Box::new(self.clone())),
                writer: UdpFullConeWriter::new(Box::new(self.clone())),
                ..UdpFullConeOpen::blackhole(0)
            })
        })
    }
}

#[tokio::test]
async fn mapped_close_failure_is_reported_and_releases_the_slot() {
    verify_close_failure(false, "BrokenPipe").await;
    verify_close_failure(true, "ConnectionReset").await;
}

async fn verify_close_failure(read_failure: bool, expected: &str) {
    let budgets = one_session();
    let state = Arc::new(Mutex::new(UdpState::default()));
    update(&state, |s| {
        s.snapshot.active_sessions = 1;
        s.snapshot.tasks_started = 1;
    });
    let (stack, outgoing) = outgoing_queue();
    let initial = SocketAddr::from(([203, 0, 113, 5], 123));
    let another = SocketAddr::from(([203, 0, 113, 6], 123));
    let (delivered, mut receipts) = mpsc::channel(3);
    let (tx, incoming) = mpsc::channel(3);
    if !read_failure {
        // The session may keep using its original mapping after a different
        // destination is refused at the live per-association limit.
        for (destination, value) in [(initial, 1), (another, 2), (initial, 3)] {
            let packet = NatDatagram {
                route: None,
                destination,
                payload: Payload::new(vec![value], &state),
            };
            assert!(
                tx.try_send(packet).is_ok(),
                "fixture queue must admit all inputs"
            );
        }
    }
    drop(tx);
    let (replies, _rx) = mpsc::channel(1);
    let args = NatSessionArgs {
        id: 1,
        route: None,
        nat_key: NatSessionKey::Mapped {
            owner: 1,
            filtering: NativeTunUdpNatPolicy::EndpointIndependent,
            nat: NatMapKey::EndpointIndependent(SocketAddr::from(([198, 18, 1, 1], 10001))),
        },
        initial_target: initial,
        initial_payload: vec![1],
        initial_dscp: None,
        incoming,
        replies,
        outgoing,
        dispatcher: Arc::new(FailingClose {
            budgets: Arc::clone(&budgets),
            read_failure,
            delivered,
        }),
        idle_timeout: Duration::ZERO,
        establishment_timeout: BOUND,
        max_payload: 1472,
        stop: CancellationToken::new(),
        state: Arc::clone(&state),
        guard: SessionGuard {
            state: Arc::clone(&state),
            _permit: Some(budgets.reserve_udp_session().expect("one slot")),
        },
        dns: None,
        inbound: None,
        resource_budgets: Some(Arc::clone(&budgets)),
    };
    let result = tokio::time::timeout(BOUND, nat_session(args))
        .await
        .expect("association drain");
    joined_nat(Ok(result), &mut BTreeMap::new(), &mut UdpIngressTable::default(), &state);
    stack.stop().await.expect("stop stack");
    let terminal = report(&state, false, false);
    assert!(
        terminal.clean() && budgets.reserve_udp_session().is_some(),
        "{terminal:?}"
    );
    assert_eq!(terminal.snapshot.failed_sessions, 1, "{terminal:?}");
    if !read_failure {
        assert_eq!(receipts.try_recv(), Ok((initial, vec![1])));
        assert_eq!(receipts.try_recv(), Ok((initial, vec![3])));
        assert_eq!(terminal.snapshot.sent_datagrams, 2);
    }
    assert_eq!(
        receipts.try_recv(),
        Err(mpsc::error::TryRecvError::Disconnected)
    );
    assert!(
        matches!(&terminal.records[0].end, TunUdpEnd::Failed(reason) if reason.contains(expected)),
        "{terminal:?}"
    );
}
