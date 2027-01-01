// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Force cancellation or refusal before a socket can exist, then offer a fresh target.
use super::*;
use std::sync::atomic::AtomicBool;

struct Opening {
    inner: Arc<LocalAdaptiveTestDispatcher>,
    first: AtomicBool,
    pause: bool,
    observed: mpsc::UnboundedSender<SocketAddr>,
}

impl UdpDispatcher for Opening {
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

    fn bind_server_direct_udp_socket<'a>(
        &'a self,
        request: ServerDirectUdpBindRequest,
        cancel: &'a CancellationToken,
    ) -> NativeFuture<'a, Result<BoundServerDirectUdpSocket, UdpDispatchError>> {
        Box::pin(async move {
            self.observed
                .send(request.real_remote)
                .expect("binding entry");
            if self.first.swap(false, Ordering::AcqRel) {
                if self.pause {
                    return std::future::pending().await;
                }
                return Err(UdpDispatchError::Platform(
                    crate::PlatformNetworkError::OutboundSocketLimit,
                ));
            }
            self.inner
                .bind_server_direct_udp_socket(request, cancel)
                .await
        })
    }
}

async fn first_bind(pause: bool, destinations: u32) {
    let (observed, mut attempts) = mpsc::unbounded_channel();
    let dispatcher = Arc::new(Opening {
        inner: LocalAdaptiveTestDispatcher::new(),
        first: AtomicBool::new(true),
        pause,
        observed,
    });
    let budgets = CoreResourceBudgets::from_limits(weneed_config_adapter::GeneralLimits {
        max_udp_sessions: 1,
        max_udp_destinations_per_session: destinations,
        ..Default::default()
    });
    let policy = NativeTunUdpNatPlan {
        max_sessions: Some(1),
        ..Default::default()
    };
    let session =
        reserve_inbound_udp_nat_session(Some(&budgets), "local", policy).expect("initial permit");
    let input = AdaptiveUdpNatConfig::new(
        dispatcher,
        Some(Arc::clone(&budgets)),
        None,
        None,
        None,
        InboundPrincipal::default(),
        policy,
        CancellationToken::new(),
    )
    .with_session_permit(session);
    let (pool, mut replies) = AdaptiveUdpNatPool::new(input);
    let a = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("first local destination");
    let b = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("next local destination");
    let from = a.local_addr().expect("first");
    let to = b.local_addr().expect("second");
    let first = ip_dest(from.ip(), from.port());
    let next = ip_dest(to.ip(), to.port());
    if pause {
        let mut pending = Box::pin(pool.send_confirmed(first.clone(), vec![1]));
        tokio::select! {
            result=&mut pending=>panic!("unexpected write before a socket: {result:?}"),
            entered=attempts.recv()=>assert_eq!(entered,Some(from)),
        }
        drop(pending);
    } else {
        let result = pool.send_confirmed(first.clone(), vec![1]).await;
        assert!(matches!(
            result,
            Err(UdpDispatchError::Platform(
                crate::PlatformNetworkError::OutboundSocketLimit
            ))
        ));
        assert_eq!(attempts.recv().await, Some(from));
    }
    assert_eq!(pool.active_direct_sockets(), 0);
    let fresh = pool
        .send_confirmed(next.clone(), vec![2])
        .await
        .expect("fresh decision");
    let (receiver, logical, byte) = if fresh.blocked {
        let retried = pool
            .send_confirmed(first.clone(), vec![3])
            .await
            .expect("reuse refused target");
        assert!(!retried.blocked && !retried.dropped);
        (&a, first, 3)
    } else {
        assert!(!fresh.dropped);
        (&b, next, 2)
    };
    let address = receiver.local_addr().expect("bound peer");
    assert_eq!(attempts.recv().await, Some(address));
    let mut wire = [0; 2];
    let (n, source) = receiver
        .recv_from(&mut wire)
        .await
        .expect("actual delivered upload");
    assert_eq!(&wire[..n], &[byte]);
    assert_eq!(
        receiver
            .send_to(&[byte], source)
            .await
            .expect("actual datagram reply"),
        1
    );
    let reply = replies.recv().await.expect("returned reply");
    assert_eq!((reply.source, reply.payload), (logical, vec![byte]));
    let count = pool.stats_snapshot().filtered_drops;
    pool.close().await;
    let final_slots = budgets.udp_sessions.occupied();
    println!(
        "OBS prebind pause={pause} destinations={destinations} first_sockets=0 fresh_blocked={} delivered={byte} filtered={count} final={final_slots}",
        fresh.blocked
    );
    assert_eq!(final_slots, 0);
    assert!(
        !fresh.blocked,
        "a target with no socket and no upload held a destination slot"
    );
}

#[tokio::test]
async fn explicit_bind_refusal_does_not_spend_a_destination() {
    tokio::time::timeout(Duration::from_secs(60), first_bind(false, 1))
        .await
        .expect("bounded refusal");
}

#[tokio::test]
async fn abandoning_the_first_bind_does_not_spend_a_destination() {
    tokio::time::timeout(Duration::from_secs(60), first_bind(true, 1))
        .await
        .expect("bounded cancellation");
}

#[tokio::test]
async fn positive_control_reaches_a_fresh_target_if_capacity_is_available() {
    for pause in [false, true] {
        tokio::time::timeout(Duration::from_secs(60), first_bind(pause, 2))
            .await
            .expect("control");
    }
}
