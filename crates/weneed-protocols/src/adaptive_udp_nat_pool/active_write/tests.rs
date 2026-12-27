// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::*;
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

const LIMIT: Duration = Duration::from_secs(30);

#[test]
fn only_the_selected_bucket_can_renew_a_waiting_write() {
    let base = Instant::now();
    let policy = AtomicU64::new(1_000);
    let selected = AtomicU64::new(0);
    let unrelated = AtomicU64::new(0);
    let cancel = CancellationToken::new();
    let current = ActiveWrite::new(base, &policy, &selected, &cancel);
    let other = ActiveWrite::new(base, &policy, &unrelated, &cancel);
    assert_eq!(current.remaining(700), Some(Duration::from_nanos(300)));
    unrelated.store(990, Ordering::Release);
    assert_eq!(current.remaining(1_001), Some(Duration::ZERO));
    assert_eq!(other.remaining(1_001), Some(Duration::from_nanos(989)));
    selected.store(2_000, Ordering::Release);
    assert_eq!(current.remaining(2_800), Some(Duration::from_nanos(200)));
    // A reader may advance the stamp between taking now and loading last.
    assert_eq!(current.remaining(1_999), Some(Duration::from_nanos(1_000)));
    policy.store(0, Ordering::Release);
    assert_eq!(current.remaining(u64::MAX), None);
}

#[tokio::test]
async fn a_blocked_physical_write_is_revoked_once_without_resetting_a_sibling() {
    tokio::time::timeout(LIMIT, async {
        let cancel = CancellationToken::new();
        let sibling = CancellationToken::new();
        let drain = CancellationToken::new();
        let finite = AtomicU64::new(duration_ns(Duration::from_secs(1)));
        let last = AtomicU64::new(0);
        let (mut writer, mut peer) = tokio::io::duplex(1);
        let mut calls = 0;
        {
            let send = std::pin::pin!(async {
                calls += 1;
                writer.write_all(b"partial").await?;
                writer.flush().await?;
                Ok(())
            });
            let current = ActiveWrite::new(Instant::now(), &finite, &last, &cancel);
            let pending = current.submit(Some(&drain), send);
            tokio::pin!(pending);
            tokio::select! {
                biased;
                outcome=&mut pending=>panic!("unblocked physical write: {outcome:?}"),
                first=peer.read_u8()=>assert_eq!(first.expect("first byte"),b'p'),
            }
            assert_eq!(pending.await.expect("observed idle"), Progress::Idle);
        }
        assert_eq!(calls, 1);
        assert!(cancel.is_cancelled());
        assert!(!sibling.is_cancelled());
        drop(writer);
        let mut tail = Vec::new();
        peer.read_to_end(&mut tail)
            .await
            .expect("close interrupted write");
        assert!(tail.is_empty() || tail == b"a");
    })
    .await
    .expect("no timeout on the physical write");
}

#[tokio::test]
async fn drain_inherits_the_original_write_and_explicit_errors_remain_visible() {
    tokio::time::timeout(LIMIT, async {
        let cancel = CancellationToken::new();
        let drain = CancellationToken::new();
        let idle = AtomicU64::new(duration_ns(Duration::from_secs(1)));
        let last = AtomicU64::new(0);
        let release = CancellationToken::new();
        let mut calls = 0;
        let result = {
            let write = std::pin::pin!(async {
                calls += 1;
                release.cancelled().await;
                Err(UdpDispatchError::Io(std::io::ErrorKind::ConnectionReset))
            });
            let pending =
                ActiveWrite::new(Instant::now(), &idle, &last, &cancel).submit(Some(&drain), write);
            tokio::pin!(pending);
            tokio::select! {
                biased;
                result=&mut pending=>panic!("operation should be pending: {result:?}"),
                ()=std::future::ready(())=>{}
            }
            drain.cancel();
            release.cancel();
            pending.await
        };
        assert!(matches!(
            result,
            Err(UdpDispatchError::Io(std::io::ErrorKind::ConnectionReset))
        ));
        assert_eq!(calls, 1);
        assert!(!cancel.is_cancelled());
    })
    .await
    .expect("drain detached a send");
}

struct Routes {
    peer: std::net::SocketAddr,
    blocked: CancellationToken,
}

impl crate::udp_hooks::UdpDispatcher for Routes {
    fn plan_server_udp_route<'a>(
        &'a self,
        request: crate::udp_hooks::ServerUdpRouteRequest,
        _: &'a CancellationToken,
    ) -> crate::native_socks_transport::NativeFuture<
        'a,
        Result<Option<crate::udp_hooks::ServerUdpRoutePlan>, UdpDispatchError>,
    > {
        use crate::udp_hooks::{ServerUdpOutboundKind, ServerUdpRoutePlan, UdpRouteBucket};
        let short = request.logical.port() == 5354;
        Box::pin(async move {
            Ok(Some(ServerUdpRoutePlan {
                effective_target: request.logical,
                bucket: UdpRouteBucket {
                    outbound_index: usize::from(short),
                    mapping: request.base_mapping,
                    filtering: request.base_filtering,
                },
                outbound_kind: ServerUdpOutboundKind::Direct {
                    real_remote: self.peer,
                    resolved_bind_opt: None,
                    route_network_selection: None,
                    route_udp_noise: None,
                    udp_connect: false,
                },
                resolver_scope: request.scope,
                udp_timeout_secs_override: Some(u64::from(short)),
                udp_disable_domain_unmapping: false,
            }))
        })
    }
    fn bind_server_direct_udp_socket<'a>(
        &'a self,
        request: crate::udp_hooks::ServerDirectUdpBindRequest,
        _: &'a CancellationToken,
    ) -> crate::native_socks_transport::NativeFuture<
        'a,
        Result<crate::udp_hooks::BoundServerDirectUdpSocket, UdpDispatchError>,
    > {
        Box::pin(async move {
            if request.outbound_index == 1 && !self.blocked.is_cancelled() {
                self.blocked.cancel();
                return std::future::pending().await;
            }
            let socket = tokio::net::UdpSocket::bind((std::net::Ipv4Addr::LOCALHOST, 0)).await?;
            Ok(crate::udp_hooks::BoundServerDirectUdpSocket {
                socket: Arc::new(socket),
                lease: None,
                permit: None,
                authority: None,
                egress_filter: None,
                udp_noise: None,
            })
        })
    }
    fn open_destination<'a>(
        &'a self,
        _: crate::udp_hooks::UdpDestinationOpenRequest<'a>,
        _: &'a CancellationToken,
    ) -> crate::native_socks_transport::NativeFuture<
        'a,
        Result<crate::udp_hooks::UdpOpen, UdpDispatchError>,
    > {
        Box::pin(async { Err(UdpDispatchError::Unsupported) })
    }
}

#[tokio::test]
async fn shutdown_interrupts_admission_to_a_full_retirement_set() {
    use super::super::{AdaptiveUdpNatConfig, AdaptiveUdpNatPool};

    tokio::time::timeout(LIMIT, async {
        let routes = Arc::new(Routes {
            peer: std::net::SocketAddr::from((std::net::Ipv4Addr::LOCALHOST, 0)),
            blocked: CancellationToken::new(),
        });
        let config = AdaptiveUdpNatConfig::new(
            routes,
            None,
            None,
            None,
            None,
            weneed_routing_core::InboundPrincipal::default(),
            weneed_config_adapter::NativeTunUdpNatPlan::default(),
            CancellationToken::new(),
        );
        let (pool, _replies) =
            AdaptiveUdpNatPool::new_with_write_idle(config, CancellationToken::new());
        let release = CancellationToken::new();
        {
            let mut set = pool.retiring.0.lock().await;
            for _ in 0..MAX_RETIRING {
                let gate = release.clone();
                set.spawn(async move { gate.cancelled().await });
            }
        }
        let mut reserve = std::pin::pin!(pool.retiring.reserve(&pool));
        tokio::select! {
            biased;
            _ = &mut reserve => panic!("unexpected capacity in the full set"),
            () = std::future::ready(()) => {}
        }
        let mut close = std::pin::pin!(pool.close());
        tokio::select! {
            biased;
            () = &mut close => panic!("cleanup bypassed the occupied set"),
            result = &mut reserve => assert!(matches!(
                result, Err(UdpDispatchError::Dispatch(crate::TcpDispatchError::Cancelled))
            )),
        }
        release.cancel();
        close.await;
        assert!(pool.retiring.0.lock().await.is_empty());
        assert_eq!(pool.stats_snapshot().proxy_close_timeouts, 0);
    })
    .await
    .expect("a full retirement set blocked shutdown");
}

#[tokio::test]
async fn an_unlimited_route_keeps_its_socket_after_another_bucket_stalls_inside_bind() {
    use super::super::{AdaptiveUdpNatConfig, AdaptiveUdpNatPool};
    use std::net::Ipv4Addr;
    use weneed_routing_core::{Destination, Host, Network};
    tokio::time::timeout(LIMIT, async {
        let peer = tokio::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .expect("real UDP socket");
        let blocked = CancellationToken::new();
        let routes = Arc::new(Routes {
            peer: peer.local_addr().expect("peer"),
            blocked: blocked.clone(),
        });
        let config = AdaptiveUdpNatConfig::new(
            routes,
            None,
            None,
            None,
            None,
            weneed_routing_core::InboundPrincipal::default(),
            weneed_config_adapter::NativeTunUdpNatPlan::default(),
            CancellationToken::new(),
        )
        .with_udp_idle_policy(Some(Duration::from_secs(90)), None);
        let (pool, _replies) =
            AdaptiveUdpNatPool::new_with_write_idle(config, CancellationToken::new());
        let dest =
            |port| Destination::new(Network::Udp, Host::Ip(Ipv4Addr::LOCALHOST.into()), port);
        pool.send_to(dest(5353), b"first".to_vec())
            .await
            .expect("open unlimited route");
        let mut buf = [0; 16];
        let (n, source) = peer.recv_from(&mut buf).await.expect("first");
        assert_eq!(&buf[..n], b"first");
        let short = pool.send_to(dest(5354), b"stalled".to_vec());
        tokio::pin!(short);
        tokio::select! {
            biased;
            result=&mut short=>panic!("bind was not pending: {result:?}"),
            ()=blocked.cancelled()=>{}
        }
        assert!(pool.effective_session_idle().is_none());
        assert!(pool.next_bucket_idle_deadline().is_some());
        assert!(matches!(
            short.await,
            Err(UdpDispatchError::Dispatch(
                crate::TcpDispatchError::RouteDropped
            ))
        ));
        assert!(!pool.is_session_idle_expired());
        assert!(pool.next_bucket_idle_deadline().is_none());
        pool.send_to(dest(5354), b"fresh".to_vec())
            .await
            .expect("replace the expired bucket without a second idle scan");
        let (n, _) = peer.recv_from(&mut buf).await.expect("fresh route");
        assert_eq!(&buf[..n], b"fresh");
        pool.send_to(dest(5353), b"next".to_vec())
            .await
            .expect("active sibling");
        let (n, after) = peer.recv_from(&mut buf).await.expect("next");
        assert_eq!(&buf[..n], b"next");
        assert_eq!(source, after);
        pool.close().await;
        assert_eq!(pool.stats_snapshot().active_direct_sockets, 0);
    })
    .await
    .expect("stalled bind held the bucket beyond its idle policy");
}
