// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Verify policy publication and route epochs at writer barriers, independently of the receipt.
use super::*;

struct Policy {
    adapter: Adapter,
}

impl UdpDispatcher for Policy {
    fn group_selection_epoch(&self) -> u64 {
        self.adapter.inner.group_selection_epoch()
    }

    fn open_destination<'a>(
        &'a self,
        _: crate::udp_hooks::UdpDestinationOpenRequest<'a>,
        _: &'a CancellationToken,
    ) -> NativeFuture<'a, Result<UdpOpen, UdpDispatchError>> {
        Box::pin(std::future::ready(Err(UdpDispatchError::Unsupported)))
    }

    fn plan_server_udp_route<'a>(
        &'a self,
        req: ServerUdpRouteRequest,
        stop: &'a CancellationToken,
    ) -> NativeFuture<'a, Result<Option<ServerUdpRoutePlan>, UdpDispatchError>> {
        let seconds = if req.logical.port() == 2011 { 120 } else { 0 };
        Box::pin(async move {
            let mut plan = self
                .adapter
                .plan_server_udp_route(req, stop)
                .await?
                .expect("proxy");
            plan.udp_timeout_secs_override = Some(seconds);
            Ok(Some(plan))
        })
    }

    fn open_server_proxy_udp_association<'a>(
        &'a self,
        req: crate::udp_hooks::UdpOutboundOpenRequest,
        stop: &'a CancellationToken,
    ) -> NativeFuture<'a, Result<ServerProxyUdpAssociation, UdpDispatchError>> {
        self.adapter.open_server_proxy_udp_association(req, stop)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Outcome {
    Cancelled,
    Rejected,
    Started,
}

fn check_policy(
    pool: &AdaptiveUdpNatPool,
    live: &Destination,
    epoch: u64,
    timers: usize,
    unlimited: bool,
) {
    let cache = pool.route_cache.lock().expect("cache");
    assert_eq!(cache.epoch, epoch);
    assert_eq!(cache.entries.len(), 1);
    assert!(
        cache
            .entries
            .keys()
            .any(|(key, _)| *key == crate::udp_hooks::LogicalDestKey::from_destination(live))
    );
    drop(cache);
    let idle = pool.session_idle.lock().expect("timers");
    assert_eq!(idle.bucket_idles.len(), timers);
    drop(idle);
    assert_eq!(
        pool.effective_session_idle(),
        (!unlimited).then_some(Duration::from_secs(120))
    );
    assert!(pool.next_bucket_idle_deadline().is_some());
}

async fn exercise_policy(outcome: Outcome) {
    let (entered, mut starts) = mpsc::unbounded_channel();
    let driver = Arc::new(Policy {
        adapter: Adapter {
            inner: LocalAdaptiveTestDispatcher::new(),
            trace: Arc::new(Mutex::default()),
            entered,
            opens: AtomicU64::new(0),
        },
    });
    let [live, first, collision, unrelated] = [
        ("live.test", 2011, 5101),
        ("first.test", 2012, 5102),
        ("collision.test", 2013, 5102),
        ("other.test", 2014, 5103),
    ]
    .map(|(host, port, wire)| {
        driver.adapter.inner.set_override(
            host,
            RouteOverrideRule {
                proxy_multi_target: true,
                override_dest: Some(ip_dest(Ipv4Addr::LOCALHOST.into(), wire)),
                ..Default::default()
            },
        );
        domain_dest(host, port)
    });
    let limits = CoreResourceBudgets::from_limits(weneed_config_adapter::GeneralLimits {
        max_udp_sessions: 2,
        max_udp_destinations_per_session: 2,
        ..Default::default()
    });
    let policy = NativeTunUdpNatPlan {
        mapping: NativeTunUdpNatPolicy::EndpointIndependent,
        max_sessions: Some(2),
        ..Default::default()
    };
    let permit = reserve_inbound_udp_nat_session(Some(&limits), "policy", policy).expect("session");
    let config = AdaptiveUdpNatConfig::new(
        driver.clone(),
        Some(Arc::clone(&limits)),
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
            .send_confirmed(live.clone(), vec![1])
            .await
            .expect("live")
            .blocked
    );
    received(&mut replies, &live, 1).await;
    check_policy(&pool, &live, 1, 1, false);
    let mut future = Box::pin(pool.send_confirmed(
        first.clone(),
        if outcome == Outcome::Rejected {
            Vec::new()
        } else {
            vec![2]
        },
    ));
    poll_fn(|cx| {
        assert!(future.as_mut().poll(cx).is_pending());
        Poll::Ready(())
    })
    .await;
    check_policy(&pool, &live, 1, 2, false);
    assert_eq!(limits.udp_sessions.occupied(), 2);
    if outcome == Outcome::Started {
        let release = tokio::select! {
            started = starts.recv() => started.expect("carrier barrier"),
            other = &mut future => panic!("writer did not pause: {other:?}"),
        };
        drop(future);
        let mut sibling = Box::pin(pool.send_confirmed(first.clone(), Vec::new()));
        poll_fn(|cx| {
            assert!(sibling.as_mut().poll(cx).is_pending());
            Poll::Ready(())
        })
        .await;
        let conflict = pool
            .send_confirmed(collision.clone(), vec![8])
            .await
            .expect("mapping decision");
        assert!(conflict.blocked && conflict.dropped);
        let distinct = pool
            .send_confirmed(unrelated, vec![9])
            .await
            .expect("target decision");
        assert!(distinct.blocked && !distinct.dropped);
        driver.adapter.inner.bump_epoch();
        assert!(
            !pool
                .send_confirmed(live.clone(), vec![3])
                .await
                .expect("current epoch")
                .blocked
        );
        received(&mut replies, &live, 3).await;
        check_policy(&pool, &live, 2, 2, false);
        release.send(()).expect("resume old writer");
        received(&mut replies, &first, 2).await;
        assert_eq!(
            sibling.await,
            Err(UdpDispatchError::EmptyDatagramUnsupported)
        );
        check_policy(&pool, &live, 2, 2, true);
        let again = pool
            .send_confirmed(collision, vec![10])
            .await
            .expect("still owned");
        assert!(again.blocked && again.dropped);
        assert_eq!(
            driver.adapter.trace.lock().expect("trace").as_slice(),
            &[1, 3, 2]
        );
    } else {
        if outcome == Outcome::Rejected {
            assert_eq!(
                future.await,
                Err(UdpDispatchError::EmptyDatagramUnsupported)
            );
        } else {
            drop(future);
        }
        check_policy(&pool, &live, 1, 1, false);
        assert_eq!(limits.udp_sessions.occupied(), 1);
        assert!(
            !pool
                .send_confirmed(unrelated.clone(), vec![4])
                .await
                .expect("fresh route")
                .blocked
        );
        received(&mut replies, &unrelated, 4).await;
        assert_eq!(
            driver.adapter.trace.lock().expect("trace").as_slice(),
            &[1, 4]
        );
    }
    let visible = pool.effective_session_idle();
    let trace = driver.adapter.trace.lock().expect("trace").clone();
    let published = pool.route_cache.lock().expect("cache").entries.len();
    pool.close().await;
    assert_eq!(limits.udp_sessions.occupied(), 0);
    assert_eq!(pool.active_proxy_tasks(), 0);
    assert_eq!(
        driver.adapter.opens.load(Ordering::Acquire),
        driver.adapter.inner.proxy_closes.load(Ordering::Acquire)
    );
    println!(
        "OBS publication outcome={outcome:?} after={visible:?} trace={trace:?} cache_entries={published} closed=0"
    );
}

#[tokio::test]
async fn provisional_unlimited_route_does_not_change_the_live_policy() {
    for outcome in [Outcome::Cancelled, Outcome::Rejected, Outcome::Started] {
        tokio::time::timeout(Duration::from_secs(60), exercise_policy(outcome))
            .await
            .unwrap_or_else(|_| panic!("route publication timeout: {outcome:?}"));
    }
}
