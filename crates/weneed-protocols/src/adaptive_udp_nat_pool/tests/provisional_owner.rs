// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! A request that never reached the wire must not own the reply tuple forever.
use super::*;
use std::future::poll_fn;
use std::task::Poll;
use tokio::sync::oneshot;

mod concurrent_requests;

struct Adapter {
    inner: Arc<LocalAdaptiveTestDispatcher>,
    trace: Arc<Mutex<Vec<u8>>>,
    entered: mpsc::UnboundedSender<oneshot::Sender<()>>,
    opens: AtomicU64,
}

struct Writer {
    send: EchoMultiWriter,
    trace: Arc<Mutex<Vec<u8>>>,
    entered: mpsc::UnboundedSender<oneshot::Sender<()>>,
}

impl ProtocolMultiTargetUdpWriter for Writer {
    fn send_to<'a>(
        &'a mut self,
        target: &'a Destination,
        payload: &'a [u8],
    ) -> NativeFuture<'a, Result<(), UdpDispatchError>> {
        Box::pin(async move {
            if payload.is_empty() {
                return Err(UdpDispatchError::EmptyDatagramUnsupported);
            }
            if payload == [2] {
                let (release, wait) = oneshot::channel();
                self.entered.send(release).expect("writer barrier");
                wait.await.expect("release writer");
            }
            self.trace.lock().expect("trace").push(payload[0]);
            self.send.send_to(target, payload).await
        })
    }

    fn close(&mut self) -> NativeFuture<'_, Result<(), UdpDispatchError>> {
        self.send.close()
    }
}

impl UdpDispatcher for Adapter {
    fn open_destination<'a>(
        &'a self,
        _: crate::udp_hooks::UdpDestinationOpenRequest<'a>,
        _: &'a CancellationToken,
    ) -> NativeFuture<'a, Result<UdpOpen, UdpDispatchError>> {
        Box::pin(async { Err(UdpDispatchError::Unsupported) })
    }
    fn plan_server_udp_route<'a>(
        &'a self,
        request: ServerUdpRouteRequest,
        cancel: &'a CancellationToken,
    ) -> NativeFuture<'a, Result<Option<ServerUdpRoutePlan>, UdpDispatchError>> {
        self.inner.plan_server_udp_route(request, cancel)
    }
    fn open_server_proxy_udp_association<'a>(
        &'a self,
        request: crate::udp_hooks::UdpOutboundOpenRequest,
        _: &'a CancellationToken,
    ) -> NativeFuture<'a, Result<ServerProxyUdpAssociation, UdpDispatchError>> {
        assert!(request.allow_multi_target);
        self.opens.fetch_add(1, Ordering::AcqRel);
        let (tx, rx) = mpsc::channel(16);
        Box::pin(async move {
            Ok(ServerProxyUdpAssociation::MultiTarget {
                reader: Box::new(ChannelMultiReader(rx)),
                writer: Box::new(Writer {
                    send: EchoMultiWriter {
                        replies: Some(tx),
                        closes: Arc::clone(&self.inner.proxy_closes),
                    },
                    trace: Arc::clone(&self.trace),
                    entered: self.entered.clone(),
                }),
                stream: None,
            })
        })
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Trial {
    Refused,
    Cancelled,
    Completed,
    NoClaim,
}

async fn received(replies: &mut mpsc::Receiver<AdaptiveUdpReply>, target: &Destination, byte: u8) {
    let received = replies.recv().await.expect("reply reached client");
    assert_eq!(&received.source, target);
    assert_eq!(received.payload, [byte]);
}

async fn run(trial: Trial, slots: u32) {
    let (entered, mut waiting) = mpsc::unbounded_channel();
    let trace = Arc::new(Mutex::new(Vec::new()));
    let adapter = Arc::new(Adapter {
        inner: LocalAdaptiveTestDispatcher::new(),
        trace: Arc::clone(&trace),
        entered,
        opens: AtomicU64::new(0),
    });
    let a = domain_dest("kept.test", 2101);
    let b = domain_dest("cancelled.test", 2102);
    let c = domain_dest("next.test", 2103);
    for (label, port) in [
        ("kept.test", 4301),
        ("cancelled.test", 4302),
        ("next.test", 4302),
    ] {
        adapter.inner.set_override(
            label,
            RouteOverrideRule {
                proxy_multi_target: true,
                override_dest: Some(ip_dest(Ipv4Addr::LOCALHOST.into(), port)),
                ..Default::default()
            },
        );
    }
    let budgets = CoreResourceBudgets::from_limits(weneed_config_adapter::GeneralLimits {
        max_udp_sessions: slots,
        max_udp_destinations_per_session: 2,
        ..Default::default()
    });
    let policy = NativeTunUdpNatPlan {
        max_sessions: Some(usize::try_from(slots).expect("test slots")),
        ..Default::default()
    };
    let permit = reserve_inbound_udp_nat_session(Some(&budgets), "local", policy)
        .expect("initial association");
    let config = AdaptiveUdpNatConfig::new(
        adapter.clone(),
        Some(Arc::clone(&budgets)),
        None,
        None,
        None,
        InboundPrincipal::default(),
        policy,
        CancellationToken::new(),
    )
    .with_session_permit(permit);
    let (pool, mut replies) = AdaptiveUdpNatPool::new(config);
    assert!(
        !pool
            .send_confirmed(a.clone(), vec![1])
            .await
            .expect("first")
            .blocked
    );
    received(&mut replies, &a, 1).await;
    match trial {
        Trial::Refused => {
            let result = pool.send_confirmed(b.clone(), Vec::new()).await;
            assert_eq!(
                result.expect_err("definite pre-write refusal"),
                UdpDispatchError::EmptyDatagramUnsupported
            );
        }
        Trial::Cancelled => {
            let mut active = Box::pin(pool.send_confirmed(a.clone(), vec![2]));
            let release = tokio::select! {
                observed=waiting.recv()=>observed.expect("writer occupied"),
                result=&mut active=>panic!("writer returned without release: {result:?}"),
            };
            let mut pending = Box::pin(pool.send_confirmed(b.clone(), vec![3]));
            poll_fn(|cx| {
                assert!(pending.as_mut().poll(cx).is_pending());
                Poll::Ready(())
            })
            .await;
            drop(pending);
            release.send(()).expect("resume older write");
            assert!(!active.await.expect("commit older write").blocked);
            received(&mut replies, &a, 2).await;
        }
        Trial::Completed => {
            assert!(
                !pool
                    .send_confirmed(b.clone(), vec![3])
                    .await
                    .expect("real second claim")
                    .blocked
            );
            received(&mut replies, &b, 3).await;
        }
        Trial::NoClaim => {}
    }
    // A subsequent success is a positive FIFO checkpoint for any abandoned packet.
    assert!(
        !pool
            .send_confirmed(a.clone(), vec![4])
            .await
            .expect("first still in service")
            .blocked
    );
    received(&mut replies, &a, 4).await;
    let next = pool
        .send_confirmed(c.clone(), vec![5])
        .await
        .expect("third decision");
    if !next.blocked {
        received(&mut replies, &c, 5).await;
    }
    assert!(
        !pool
            .send_confirmed(a.clone(), vec![6])
            .await
            .expect("initial survivor")
            .blocked
    );
    received(&mut replies, &a, 6).await;
    let opens = adapter.opens.load(Ordering::Acquire);
    let occupied = budgets.udp_sessions.occupied();
    let filtered = pool.stats_snapshot().filtered_drops;
    let writes = trace.lock().expect("trace").clone();
    pool.close().await;
    let after = budgets.udp_sessions.occupied();
    println!(
        "OBS speculative mode={trial:?} cap={slots} new_blocked={} opens={opens} occupied={occupied} filtered={filtered} sent={writes:?} final={after}",
        next.blocked
    );
    assert_eq!(writes.contains(&3), trial == Trial::Completed);
    assert_eq!(after, 0);
    let conflict = trial == Trial::Completed;
    assert_eq!(
        next.blocked,
        conflict && slots == 1,
        "only actual prior submissions own the tuple"
    );
    assert_eq!(
        opens,
        if conflict && slots > 1 { 2 } else { 1 },
        "do not allocate a second mapping for an unused tuple"
    );
}

macro_rules! check_trial {
    ($name:ident, $trial:ident, $slots:literal) => {
        #[tokio::test]
        async fn $name() {
            tokio::time::timeout(Duration::from_secs(60), run(Trial::$trial, $slots))
                .await
                .expect("bounded receipt");
        }
    };
}

check_trial!(
    a_rejected_first_write_does_not_shadow_a_later_owner,
    Refused,
    1
);
check_trial!(
    an_abandoned_first_write_does_not_shadow_a_later_owner,
    Cancelled,
    1
);
check_trial!(
    a_refused_tuple_does_not_cost_an_extra_slot_when_capacity_exists,
    Refused,
    2
);
check_trial!(
    a_cancelled_tuple_does_not_cost_an_extra_slot_when_capacity_exists,
    Cancelled,
    2
);
check_trial!(a_real_collision_needs_another_slot, Completed, 1);
check_trial!(a_real_collision_can_use_another_slot, Completed, 2);
check_trial!(the_no_claim_control_reuses_the_initial_slot, NoClaim, 1);

#[path = "route_publication.rs"]
mod route_publication;
