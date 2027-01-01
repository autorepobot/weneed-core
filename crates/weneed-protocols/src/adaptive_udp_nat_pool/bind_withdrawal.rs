// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Cancel a single metered upload at the boundary where its socket becomes available.
use super::*;
use crate::udp_hooks::submission::{admission::WriteAdmission, credit::Unclaimed};

struct Binding {
    dispatcher: Arc<LocalAdaptiveTestDispatcher>,
    budgets: Arc<CoreResourceBudgets>,
    revoke: CancellationToken,
    initial: SocketAddr,
    attempts: AtomicU64,
    fail_early: bool,
}

impl UdpDispatcher for Binding {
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
        let initial = req.logical.port() == self.initial.port();
        Box::pin(async move {
            let mut plan = self
                .dispatcher
                .plan_server_udp_route(req, stop)
                .await?
                .expect("direct");
            plan.udp_timeout_secs_override = Some(if initial { 75 } else { 120 });
            Ok(Some(plan))
        })
    }

    fn bind_server_direct_udp_socket<'a>(
        &'a self,
        req: ServerDirectUdpBindRequest,
        stop: &'a CancellationToken,
    ) -> NativeFuture<'a, Result<BoundServerDirectUdpSocket, UdpDispatchError>> {
        Box::pin(async move {
            self.attempts.fetch_add(1, Ordering::AcqRel);
            let initial = req.real_remote == self.initial;
            let limit =
                UdpDispatchError::Platform(crate::PlatformNetworkError::OutboundSocketLimit);
            if initial && self.fail_early {
                return Err(limit);
            }
            let permit = self.budgets.outbound_sockets.reserve().ok_or(limit)?;
            let mut socket = self
                .dispatcher
                .bind_server_direct_udp_socket(req, stop)
                .await?;
            socket.permit = Some(permit);
            if initial {
                // Complete the bind in exactly the poll that revokes this caller.
                self.revoke.cancel();
            }
            Ok(socket)
        })
    }
}

async fn verify(fail_early: bool) {
    let first = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("first peer");
    let next = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("next peer");
    let initial = first.local_addr().expect("bound");
    let fresh = next.local_addr().expect("bound");
    let budgets = CoreResourceBudgets::from_limits(weneed_config_adapter::GeneralLimits {
        max_outbound_connections: 1,
        max_udp_destinations_per_session: 1,
        max_udp_sessions: 1,
        ..Default::default()
    });
    let dispatcher = Arc::new(Binding {
        dispatcher: LocalAdaptiveTestDispatcher::new(),
        revoke: CancellationToken::new(),
        budgets: Arc::clone(&budgets),
        initial,
        attempts: AtomicU64::new(0),
        fail_early,
    });
    let policy = NativeTunUdpNatPlan {
        max_sessions: Some(1),
        ..Default::default()
    };
    let permit = reserve_inbound_udp_nat_session(Some(&budgets), "bound", policy).expect("permit");
    let input = AdaptiveUdpNatConfig::new(
        dispatcher.clone(),
        Some(Arc::clone(&budgets)),
        None,
        None,
        None,
        InboundPrincipal::default(),
        policy,
        CancellationToken::new(),
    )
    .with_session_permit(permit);
    let (pool, mut replies) = AdaptiveUdpNatPool::new(input);
    let admission = Arc::new(WriteAdmission::new(
        &CancellationToken::new(),
        None,
        &dispatcher.revoke,
        None,
    ));
    let before = pool.effective_session_idle();
    let mut bytes = Unclaimed::default();
    let result = pool
        .send_metered(
            ip_dest(initial.ip(), initial.port()),
            vec![1],
            &mut bytes,
            &admission,
        )
        .await;
    let expected = if fail_early {
        UdpDispatchError::Platform(crate::PlatformNetworkError::OutboundSocketLimit)
    } else {
        UdpDispatchError::Dispatch(crate::TcpDispatchError::Cancelled)
    };
    assert_eq!(result, Err(expected));
    assert!(bytes.into_totals().next().is_none());
    assert!(!pool.is_cancelled());
    assert!(
        pool.direct_buckets
            .lock()
            .await
            .values()
            .all(|b| !b.has_bindings())
    );
    let held = budgets.outbound_sockets.occupied();
    let cache = pool.route_cache.lock().expect("cache").entries.len();
    let timer = pool.next_bucket_idle_deadline().is_some();
    let after = pool.effective_session_idle();
    let receiver = ip_dest(fresh.ip(), fresh.port());
    let attempted = pool.send_confirmed(receiver.clone(), vec![9]).await;
    let delivered = match attempted {
        Ok(ref outcome) if !outcome.blocked && !outcome.dropped => {
            let mut data = [0; 8];
            let (n, from) = next.recv_from(&mut data).await.expect("new route");
            assert_eq!(&data[..n], &[9]);
            assert_eq!(next.send_to(&[9], from).await.expect("loopback"), 1);
            let reply = replies.recv().await.expect("new reply");
            assert_eq!((reply.source, reply.payload), (receiver, vec![9]));
            true
        }
        Err(UdpDispatchError::Platform(crate::PlatformNetworkError::OutboundSocketLimit)) => false,
        Ok(ref outcome) if outcome.blocked => false,
        _ => panic!("unexpected result: {attempted:?}"),
    };
    let attempts = dispatcher.attempts.load(Ordering::Acquire);
    pool.close().await;
    assert_eq!(budgets.udp_sessions.occupied(), 0);
    assert_eq!(budgets.outbound_sockets.occupied(), 0);
    assert_eq!(pool.active_reader_tasks(), 0);
    println!(
        "OBS cancellation early={fail_early} result={result:?} physical={held} cache={cache} timer={timer} before={before:?} after={after:?} fresh={attempted:?} binds={attempts} delivered={delivered} closed=0"
    );
    assert_eq!((cache, timer, after), (0, false, before));
    assert_eq!(held, 0, "cancelled bind is still charged before any retry");
    assert!(
        delivered,
        "new target lost physical capacity despite no committed binding"
    );
}

#[tokio::test]
async fn refusal_before_acquisition_releases_each_layer() {
    tokio::time::timeout(Duration::from_secs(60), verify(true))
        .await
        .expect("pre-bind control");
}

#[tokio::test]
async fn revocation_in_the_successful_bind_poll_leaves_no_physical_charge() {
    tokio::time::timeout(Duration::from_secs(60), verify(false))
        .await
        .expect("post-bind revocation");
}
