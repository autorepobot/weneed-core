// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Interleave receipts using the actual FIFO and a writer-side barrier.
use super::*;
use std::pin::Pin;

struct Session {
    pool: Arc<AdaptiveUdpNatPool>,
    replies: mpsc::Receiver<AdaptiveUdpReply>,
    waiting: mpsc::UnboundedReceiver<oneshot::Sender<()>>,
    adapter: Arc<Adapter>,
    limits: Arc<CoreResourceBudgets>,
    targets: [Destination; 4],
}

impl Session {
    fn prepared(mapping: NativeTunUdpNatPolicy) -> Self {
        let (entered, waiting) = mpsc::unbounded_channel();
        let adapter = Arc::new(Adapter {
            inner: LocalAdaptiveTestDispatcher::new(),
            trace: Arc::new(Mutex::default()),
            entered,
            opens: AtomicU64::new(0),
        });
        let targets = [
            ("live.test", 4301),
            ("pending.test", 4302),
            ("next.test", 4302),
            ("other.test", 4303),
        ]
        .map(|(name, port)| {
            adapter.inner.set_override(
                name,
                RouteOverrideRule {
                    proxy_multi_target: true,
                    override_dest: Some(ip_dest(Ipv4Addr::LOCALHOST.into(), port)),
                    ..Default::default()
                },
            );
            domain_dest(name, 2100)
        });
        let limits = CoreResourceBudgets::from_limits(weneed_config_adapter::GeneralLimits {
            max_udp_sessions: 1,
            max_udp_destinations_per_session: 2,
            ..Default::default()
        });
        let policy = NativeTunUdpNatPlan {
            mapping,
            max_sessions: Some(1),
            ..Default::default()
        };
        let permit =
            reserve_inbound_udp_nat_session(Some(&limits), "local", policy).expect("session");
        let config = AdaptiveUdpNatConfig::new(
            adapter.clone(),
            Some(Arc::clone(&limits)),
            None,
            None,
            None,
            InboundPrincipal::default(),
            policy,
            CancellationToken::new(),
        )
        .with_session_permit(permit);
        let (pool, replies) = AdaptiveUdpNatPool::new(config);
        Self {
            pool,
            replies,
            waiting,
            adapter,
            limits,
            targets,
        }
    }

    async fn new() -> Self {
        let mut session = Self::prepared(NativeTunUdpNatPolicy::EndpointIndependent);
        let first = session
            .pool
            .send_confirmed(session.targets[0].clone(), vec![1])
            .await
            .expect("first");
        assert!(!first.blocked);
        received(&mut session.replies, &session.targets[0], 1).await;
        session
    }

    async fn conflict(&self, index: usize, mapping: bool) {
        let next = self
            .pool
            .send_confirmed(self.targets[index].clone(), vec![99])
            .await
            .expect("capacity decision");
        assert_eq!((next.blocked, next.dropped), (true, mapping));
    }

    async fn finish(mut self, expected: &[u8], drops: u64) {
        let receipt = self
            .pool
            .send_confirmed(self.targets[0].clone(), vec![9])
            .await
            .expect("surviving target");
        assert!(!receipt.blocked);
        received(&mut self.replies, &self.targets[0], 9).await;
        assert_eq!(
            self.adapter.trace.lock().expect("trace").as_slice(),
            expected
        );
        assert_eq!(self.adapter.opens.load(Ordering::Acquire), 1);
        assert_eq!(self.limits.udp_sessions.occupied(), 1);
        assert_eq!(self.pool.stats_snapshot().filtered_drops, drops);
        self.pool.close().await;
        assert_eq!(self.limits.udp_sessions.occupied(), 0);
        assert_eq!(self.pool.active_proxy_tasks(), 0);
        assert_eq!(self.adapter.inner.proxy_closes.load(Ordering::Acquire), 1);
    }
}

async fn enqueue(mut write: Pin<&mut impl Future>) {
    poll_fn(|cx| {
        assert!(
            write.as_mut().poll(cx).is_pending(),
            "the previous packet still owns the writer"
        );
        Poll::Ready(())
    })
    .await;
}

async fn overlapping(cancel_left: bool, cancel_both: bool) {
    let mut session = Session::new().await;
    let [a, b, c, _] = session.targets.clone();
    let mut first = Box::pin(session.pool.send_confirmed(a.clone(), vec![2]));
    let release = tokio::select! {
        entered=session.waiting.recv()=>entered.expect("writer holds the first upload"),
        outcome=&mut first=>panic!("writer was not held: {outcome:?}"),
    };
    let mut left = Box::pin(session.pool.send_confirmed(b.clone(), vec![3]));
    let mut right = Box::pin(session.pool.send_confirmed(b.clone(), vec![4]));
    enqueue(left.as_mut()).await;
    enqueue(right.as_mut()).await;
    let (remaining, id) = if cancel_left {
        drop(left);
        (right, 4)
    } else {
        drop(right);
        (left, 3)
    };
    session.conflict(2, true).await;
    session.conflict(3, false).await;
    if cancel_both {
        drop(remaining);
        // Take the released tuple before the writer dequeues either abandoned item.
        let next = session
            .pool
            .send_to(c.clone(), vec![5])
            .await
            .expect("queue restored target");
        assert!(!next.blocked);
        session.conflict(1, true).await;
        release.send(()).expect("resume");
        assert!(!first.await.expect("older write").blocked);
        received(&mut session.replies, &a, 2).await;
        received(&mut session.replies, &c, 5).await;
        session.finish(&[1, 2, 5, 9], 3).await;
    } else {
        release.send(()).expect("resume");
        assert!(!first.await.expect("older write").blocked);
        assert!(!remaining.await.expect("sibling write").blocked);
        received(&mut session.replies, &a, 2).await;
        received(&mut session.replies, &b, id).await;
        session.conflict(2, true).await;
        session.finish(&[1, 2, id, 9], 3).await;
    }
}

#[tokio::test]
async fn only_the_final_cancelled_copy_releases_the_queue_reservation() {
    for cancel_left in [false, true] {
        for cancel_both in [false, true] {
            tokio::time::timeout(
                Duration::from_secs(45),
                overlapping(cancel_left, cancel_both),
            )
            .await
            .unwrap_or_else(|_| panic!("overlap left={cancel_left} both={cancel_both}"));
        }
    }
}

#[tokio::test]
async fn losing_the_receipt_during_a_write_cannot_transfer_the_reply() {
    tokio::time::timeout(Duration::from_secs(45), async {
        let mut session = Session::new().await;
        let b = session.targets[1].clone();
        let mut active = Box::pin(session.pool.send_confirmed(b.clone(), vec![2]));
        let release = tokio::select! {
            entered=session.waiting.recv()=>entered.expect("carrier started"),
            outcome=&mut active=>panic!("carrier was not held: {outcome:?}"),
        };
        drop(active);
        session.conflict(2, true).await;
        session.conflict(3, false).await;
        release.send(()).expect("complete without a receipt");
        received(&mut session.replies, &b, 2).await;
        assert_eq!(
            session.pool.send_confirmed(b, Vec::new()).await,
            Err(UdpDispatchError::EmptyDatagramUnsupported)
        );
        session.conflict(2, true).await;
        session.finish(&[1, 2, 9], 4).await;
    })
    .await
    .expect("completed upload remains mapped");
}

#[tokio::test]
async fn a_queue_only_refusal_releases_the_last_unused_destination() {
    tokio::time::timeout(Duration::from_secs(45), async {
        let mut session = Session::new().await;
        let [a, b, _, other] = session.targets.clone();
        assert!(
            !session
                .pool
                .send_to(b, Vec::new())
                .await
                .expect("queue receipt")
                .blocked
        );
        assert!(
            !session
                .pool
                .send_confirmed(a.clone(), vec![3])
                .await
                .expect("FIFO checkpoint")
                .blocked
        );
        received(&mut session.replies, &a, 3).await;
        assert!(
            !session
                .pool
                .send_confirmed(other.clone(), vec![4])
                .await
                .expect("fresh destination")
                .blocked
        );
        received(&mut session.replies, &other, 4).await;
        session.finish(&[1, 3, 4, 9], 1).await;
    })
    .await
    .expect("queued denial must release its position");
}

#[tokio::test]
async fn an_unused_address_partition_does_not_own_the_last_slot() {
    tokio::time::timeout(Duration::from_secs(45), async {
        let mut session = Session::prepared(NativeTunUdpNatPolicy::AddressDependent);
        let [_, b, c, _] = session.targets.clone();
        assert_eq!(
            session.pool.send_confirmed(b, Vec::new()).await,
            Err(UdpDispatchError::EmptyDatagramUnsupported)
        );
        let next = session
            .pool
            .send_confirmed(c.clone(), vec![8])
            .await
            .expect("replacement category");
        if !next.blocked {
            received(&mut session.replies, &c, 8).await;
        }
        session.pool.close().await;
        assert_eq!(session.limits.udp_sessions.occupied(), 0);
        assert!(!next.blocked && !next.dropped, "{next:?}");
        assert_eq!(session.adapter.opens.load(Ordering::Acquire), 2);
        assert_eq!(
            session.adapter.inner.proxy_closes.load(Ordering::Acquire),
            2
        );
    })
    .await
    .expect("unused first assignment");
}

#[tokio::test]
async fn cancelling_the_opener_does_not_cancel_a_waiting_copy() {
    tokio::time::timeout(Duration::from_secs(45), async {
        let mut session = Session::prepared(NativeTunUdpNatPolicy::EndpointIndependent);
        let b = session.targets[1].clone();
        let mut first = Box::pin(session.pool.send_confirmed(b.clone(), vec![3]));
        let mut sibling = Box::pin(session.pool.send_confirmed(b.clone(), vec![4]));
        enqueue(first.as_mut()).await;
        enqueue(sibling.as_mut()).await;
        drop(first);
        assert!(!sibling.await.expect("pending sibling").blocked);
        received(&mut session.replies, &b, 4).await;
        session.conflict(2, true).await;
        session.finish(&[4, 9], 1).await;
    })
    .await
    .expect("sibling retains the opening association");
}

#[tokio::test]
async fn an_unpolled_owner_returns_its_unused_slot_to_another_partition() {
    tokio::time::timeout(Duration::from_secs(45), async {
        let mut session = Session::prepared(NativeTunUdpNatPolicy::AddressDependent);
        let [_, b, c, _] = session.targets.clone();
        let mut first = Box::pin(session.pool.send_confirmed(b, vec![3]));
        enqueue(first.as_mut()).await;
        drop(first);
        let other = session
            .pool
            .send_confirmed(c.clone(), vec![7])
            .await
            .expect("new owner");
        assert!(!other.blocked && !other.dropped);
        received(&mut session.replies, &c, 7).await;
        session.pool.close().await;
        assert_eq!(
            session.adapter.trace.lock().expect("writes").as_slice(),
            &[7]
        );
        assert_eq!(session.adapter.opens.load(Ordering::Acquire), 1);
        assert_eq!(
            session.adapter.inner.proxy_closes.load(Ordering::Acquire),
            1
        );
        assert_eq!(session.limits.udp_sessions.occupied(), 0);
    })
    .await
    .expect("opener cancelled before its worker ran");
}
