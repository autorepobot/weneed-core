// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::*;
use crate::PlatformNetwork;
use crate::vless_raw_state::{RawCounters, RawSessionFacts};
use std::net::Ipv4Addr;
use weneed_config_adapter::{GeneralQuicLimits, NativeQuicGeneralPlan, OutboundProtocolPlan};
use weneed_routing_core::{Destination, FirstAddress, Host, Network};

#[test]
fn datagram_budget_counts_both_queues_and_enforces_the_exact_limit() {
    use crate::quic_shared::QuicMemoryBudget;
    use crate::vless_quic::configure_datagram_budget;

    use weneed_config_adapter::{NativeQuicWindowPlan, QuicDatagrams};
    let windows = NativeQuicWindowPlan::default().proxy_windows(false, GeneralQuicLimits::default());
    let mut transport = quinn::TransportConfig::default();
    for (queue, extra) in [
        (QuicDatagrams::Disabled, 0),
        (QuicDatagrams::Heartbeat, 131_072),
        (QuicDatagrams::Relay, 2_097_152),
    ] {
        let cost = configure_datagram_budget(&mut transport, windows, queue);
        assert_eq!(cost, 31_457_280 + extra);
        let budget = QuicMemoryBudget::new(cost - 1);
        assert!(budget.try_reserve(cost).is_none());
        budget.set_limit_bytes(cost);
        let guard = budget.try_reserve(cost).unwrap();
        assert!(budget.try_reserve(1).is_none());
        budget.set_limit_bytes(0);
        let second = budget.try_reserve(cost).unwrap();
        assert_eq!(budget.used_bytes(), cost * 2);
        drop((guard, second));
        assert_eq!(budget.used_bytes(), 0);
    }
    assert_eq!(QuicDatagrams::Relay.with_windows(u64::MAX), u64::MAX);
    transport.chrome_parrot(true);
    for (queue, bytes) in [
        (QuicDatagrams::Heartbeat, 26_345_472),
        (QuicDatagrams::Relay, 28_311_552),
    ] {
        assert_eq!(configure_datagram_budget(&mut transport, windows, queue), bytes);
    }
}

#[derive(Clone, Copy, Debug)]
enum End {
    Stop,
    Caller,
    Revoked,
    DropDial,
}

async fn silent_peer(protocol: &str, end: End) {
    let receiver = tokio::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .unwrap();
    let mut settings = serde_json::json!({"password":"test"});
    if protocol == "tuic" {
        settings["uuid"] = serde_json::json!("11111111-2222-3333-4444-555555555555");
    }
    let cfg = serde_json::json!({
        "general":{"schema":{"major":1,"minor":0}},
        "inbound":[{"tag":"local","protocol":"socks","listen":{"address":"127.0.0.1","port":1080}}],
        "outbound":[{"tag":"peer","protocol":protocol,
            "server":{"address":"127.0.0.1","port":receiver.local_addr().unwrap().port()},
            "security":{"type":"tls","settings":{"serverName":"local.test","insecure":true}},
            "settings":settings}],
        "route":{"final":"peer"}
    });
    let cfg = weneed_config_adapter::parse_native_config_json(&cfg.to_string()).unwrap();
    let platform = PlatformNetwork::default();
    let authority = platform.network_authority().clone();
    let counters = Arc::new(RawCounters::default());
    let destination = Destination::new(Network::Tcp, Host::Ip(Ipv4Addr::LOCALHOST.into()), 443);
    let token = CancellationToken::new();
    macro_rules! check {
        ($ep:ident) => {{
            let dial = || {
                $ep.begin_scoped(
                    &destination,
                    Instant::now() + Duration::from_secs(30),
                    &token,
                    Arc::new(RawSessionFacts::new()),
                    None,
                )
            };
            let mut pending = Box::pin(dial());
            let mut buf = [0; 4096];
            let (_, src) = tokio::select! {
                r = receiver.recv_from(&mut buf) => r.unwrap(),
                _ = &mut pending => panic!("silent peer completed the handshake"),
            };
            // The first datagram proves ownership of a real socket and lease.
            assert!(authority.snapshot().active_leases > 0);
            match end {
                End::Stop => {
                    // Deliberately leave the dial unpolled until shutdown returns.
                    $ep.shutdown().await;
                    assert_eq!(pending.await.err().unwrap().kind, Kind::Cancelled);
                }
                End::Caller => {
                    token.cancel();
                    assert_eq!(pending.await.err().unwrap().kind, Kind::Cancelled);
                }
                End::Revoked => {
                    authority.stop();
                    assert_eq!(pending.await.err().unwrap().kind, Kind::Cancelled);
                }
                End::DropDial => drop(pending),
            }
            $ep.shutdown().await;
            let done = $ep.transport_snapshot();
            assert!(done.clean(), "{protocol} {end:?} {done:?}");
            assert!(done.tasks_started > 0);
            assert_eq!(authority.snapshot().active_leases, 0);
            assert!(src.port() != 0 && done.sockets_opened == 1 && done.sockets_closed == 1, "{protocol} {end:?} {done:?}");
            assert_eq!(dial().await.err().unwrap().kind, Kind::Cancelled);
            $ep.shutdown().await;
            assert_eq!($ep.transport_snapshot(), done);
        }};
    }
    match cfg.outbounds()[0].protocol() {
        #[cfg(feature = "transport-hysteria2")]
        OutboundProtocolPlan::Hysteria2(plan) => {
            let ep = crate::hysteria2::Hysteria2OutboundEndpoint::prepare(
                plan,
                crate::quic_endpoint::QuicEndpointPrepareContext {
                    dial_options: None,
                    platform,
                    counters,
                    resolution_backend: None,
                    selector: Arc::new(FirstAddress),
                    general_quic: NativeQuicGeneralPlan::default(),
                    quic_limits: GeneralQuicLimits::default(),
                },
            )
            .unwrap();
            check!(ep);
        }
        #[cfg(feature = "transport-tuic")]
        OutboundProtocolPlan::Tuic(plan) => {
            let ep = crate::tuic::TuicOutboundEndpoint::prepare(
                plan,
                crate::quic_endpoint::QuicEndpointPrepareContext {
                    dial_options: None,
                    platform,
                    counters,
                    resolution_backend: None,
                    selector: Arc::new(FirstAddress),
                    general_quic: NativeQuicGeneralPlan::default(),
                    quic_limits: GeneralQuicLimits::default(),
                },
            )
            .unwrap();
            check!(ep);
        }
        _ => unreachable!(),
    }
}

#[tokio::test]
async fn auxiliary_children_finish_before_driver_and_failure_reply() {
    struct Completion(Arc<AtomicUsize>, usize);
    impl Drop for Completion {
        fn drop(&mut self) {
            if self.1 == 2 {
                assert_eq!(self.0.load(Relaxed), 2, "driver exited before children");
            }
            self.0.fetch_add(1, Relaxed);
        }
    }
    use std::sync::atomic::AtomicUsize;
    let pool = SessionPool::<()>::new();
    let completed = Arc::new(AtomicUsize::new(0));
    let markers = Arc::clone(&completed);
    let error = pool
        .acquire(
            Instant::now() + Duration::from_secs(10),
            &CancellationToken::new(),
            |_| None,
            move |drivers, resources| async move {
                let marker = Completion(Arc::clone(&markers), 2);
                drivers.spawn(async move {
                    let _marker = marker;
                    std::future::pending::<()>().await;
                });
                let (launched, ready) = oneshot::channel();
                let children = Arc::downgrade(&resources.aux);
                resources.aux.spawn(async move {
                    let _marker = Completion(Arc::clone(&markers), 0);
                    children.upgrade().unwrap().spawn(async move {
                        let _marker = Completion(markers, 1);
                        launched.send(()).unwrap();
                        std::future::pending::<()>().await;
                    });
                    std::future::pending::<()>().await;
                });
                ready.await.unwrap();
                Err(failure(Kind::Authentication))
            },
        )
        .await
        .err()
        .unwrap();
    assert_eq!(error.kind, Kind::Authentication);
    assert_eq!(completed.load(Relaxed), 3);
    pool.shutdown(Instant::now() + STOP_BUDGET).await;
    let stats = pool.snapshot();
    assert_eq!(stats.tasks_started, 4);
    assert!(stats.clean(), "{stats:?}");
}

#[tokio::test]
async fn turnover_session_window_remains_observable_until_its_last_owner_exits() {
    let counters = Arc::new(Counters::default());
    let windows = Arc::default();
    let resources = SessionResources::new(&counters, &windows);
    let budget = QuicMemoryBudget::new(16);
    resources.reserve_window(&budget, 8, "test", "pool").await.unwrap();
    let guard = resources.window.get().unwrap();
    let observer = Arc::clone(&resources);
    assert!(std::ptr::eq(guard, observer.window.get().unwrap()));
    let duplicate = resources.reserve_window(&budget, 8, "test", "pool").await.unwrap_err();
    assert_eq!(duplicate.kind, Kind::Internal);
    assert_eq!(budget.snapshot().rejected_total, 0);
    let denied = resources.reserve_window(&budget, 9, "test", "pool").await.unwrap_err();
    assert_eq!(denied.kind, Kind::Platform(crate::PlatformNetworkError::QuicMemoryLimit));
    assert_eq!(budget.snapshot().rejected_total, 1);
    assert_eq!(budget.used_bytes(), 8);
    assert!(Arc::into_inner(resources).is_none());
    assert_eq!(budget.used_bytes(), 8);
    drop(observer);
    assert_eq!(budget.used_bytes(), 0);
}

#[tokio::test]
async fn auxiliary_shutdown_rejects_late_children_and_counts_panic_once() {
    let resources = SessionResources::new(&Arc::new(Counters::default()), &Arc::default());
    let (tx, rx) = oneshot::channel();
    resources.aux.spawn(async move {
        tx.send(()).unwrap();
        panic!("controlled auxiliary panic");
    });
    rx.await.unwrap();
    resources.aux.stop_auxiliary().await;
    resources
        .aux
        .spawn(async { panic!("late auxiliary task admitted") });
    resources.aux.stop_auxiliary().await;
    let stats = resources.aux.counters.snapshot();
    assert_eq!(stats.tasks_started, 1);
    assert_eq!(stats.tasks_joined, 1);
    assert_eq!(stats.task_failures, 1);
    assert!(!stats.clean());
}

#[tokio::test]
async fn lifecycle_inflight_quic_stops_and_joins_before_port_reuse() {
    for protocol in [
        #[cfg(feature = "transport-hysteria2")]
        "hysteria2",
        #[cfg(feature = "transport-tuic")]
        "tuic",
    ] {
        for end in [End::Stop, End::Caller, End::Revoked, End::DropDial] {
            tokio::time::timeout(Duration::from_secs(5), silent_peer(protocol, end))
                .await
                .expect("shutdown waited for the dial deadline");
        }
    }
}
