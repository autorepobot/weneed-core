// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::collections::BTreeMap;

use super::*;
use weneed_platform_net::network_authority::{NetworkPath, NetworkSourceSnapshot, PathId};
use crate::{NetworkAuthority, PlatformNetwork, PlatformNetworkPurpose};

pub(super) fn network_snapshot(
    sequence: u64,
    default: u64,
    paths: &[u64],
) -> NetworkSourceSnapshot {
    NetworkSourceSnapshot {
        source_epoch: 1,
        accepted_sequence: sequence,
        default_ipv4: Some(PathId(default)),
        paths: paths
            .iter()
            .map(|id| {
                NetworkPath::new(
                    PathId(*id),
                    Some(std::net::IpAddr::V4(Ipv4Addr::new(
                        127,
                        0,
                        0,
                        u8::try_from(*id).unwrap(),
                    ))),
                )
            })
            .collect(),
        resolver_view: sequence,
    }
}

pub(super) fn network_pool(
    authority: &NetworkAuthority,
    platform: &PlatformNetwork,
    addresses: BTreeMap<PathId, SocketAddr>,
    policy: GrpcCorePolicy,
) -> GrpcClientPool {
    let authority = authority.clone();
    let pool_authority = authority.clone();
    let platform = platform.clone();
    let connector: GrpcConnector = Arc::new(move |deadline, cancellation| {
        let authority = authority.clone();
        let platform = platform.clone();
        let addresses = addresses.clone();
        Box::pin(async move {
            let candidate = authority.begin_candidate().map_err(io::Error::other)?;
            let address = addresses
                .get(&candidate.path().id)
                .copied()
                .ok_or_else(|| io::Error::other("selected test parent is absent"))?;
            let check = || {
                if cancellation.is_cancelled() {
                    Err(crate::PlatformNetworkError::Cancelled)
                } else if Instant::now() >= deadline {
                    Err(crate::PlatformNetworkError::DeadlineExceeded)
                } else {
                    Ok(())
                }
            };
            let (socket, lease) = platform
                .connect_tcp_tokio_event_with_lease_scoped(
                    PlatformNetworkPurpose::RealityTcp,
                    address,
                    None,
                    deadline,
                    check,
                    cancellation.cancelled(),
                    Some(candidate.scope()),
                )
                .await
                .map_err(io::Error::other)?;
            Ok((
                RawIo::with_network_lease(RawIo::Plain(socket), lease),
                facts(),
            ))
        })
    });
    let config = weneed_config_adapter::parse_native_config_json(
        r#"{
            "general":{"schema":{"major":1,"minor":0}},
            "inbound":[{"tag":"socks-in","protocol":"socks","listen":{"address":"127.0.0.1","port":1080}}],
            "outbound":[{
                "tag":"grpc-out",
                "protocol":"vless",
                "server":{"address":"logical-authority.test","port":80},
                "settings":{"uuid":"00000000-0000-0000-0000-000000000001"},
                "transport":{
                    "type":"grpc",
                    "settings":{"serviceName":"network-pool","initialWindowBytes":65535}
                }
            }],
            "route":{"final":"grpc-out"}
        }"#,
    )
    .unwrap();
    let plan = config.outbounds()[0].stream().unwrap().grpc().unwrap();
    GrpcClientPool::new_with_authority(
        GrpcClientOptions::from_plan(plan, "logical-authority.test", false),
        policy,
        connector,
        pool_authority,
    )
}

#[tokio::test]
async fn default_change_retains_old_stream_new_parent_and_path_reset_is_scoped() {
    bounded(async {
        let mut first_server = Server::new().await;
        let mut second_server = Server::new().await;
        let authority = NetworkAuthority::from_snapshot(network_snapshot(1, 1, &[1, 2])).unwrap();
        let platform = PlatformNetwork::default().with_network_authority(authority.clone());
        let pool = network_pool(
            &authority,
            &platform,
            BTreeMap::from([
                (PathId(1), first_server.address),
                (PathId(2), second_server.address),
            ]),
            GrpcCorePolicy::strict(),
        );
        let mut first = pool
            .open(Instant::now() + BOUND, &CancellationToken::new())
            .await
            .unwrap();
        let first_lease = first.network_lease().expect("actual parent lease");
        let current = pool.0.state.lock().unwrap().parents.first().cloned().unwrap();
        assert_eq!(first_lease.id(), current.network_lease.as_ref().unwrap().id());
        drop(current);
        let first_generation = generation(&mut first);
        let first_rpc = first_server.request().await;
        authority
            .apply_snapshot(network_snapshot(2, 2, &[1, 2]))
            .unwrap();
        let mut second = pool
            .open(Instant::now() + BOUND, &CancellationToken::new())
            .await
            .unwrap();
        assert!(generation(&mut second) > first_generation);
        let second_rpc = second_server.request().await;
        authority
            .apply_snapshot(network_snapshot(3, 1, &[1]))
            .unwrap();
        let mut second_error = None;
        for operation in 0..2 {
            let result = if operation == 0 {
                second.write_all(b"reset").await
            } else {
                second.shutdown().await
            };
            if let Err(error) = result {
                second_error = Some(error);
                break;
            }
        }
        assert!(
            second_error.is_some(),
            "invalidated parent kept accepting IO"
        );
        drop(second);
        drop(second_rpc);
        exchange(first, first_rpc, b"old-retained").await;
        let snapshot = pool.shutdown().await;
        assert_joined(snapshot);
        first_server.close().await;
        second_server.close().await;
    })
    .await;
}

#[tokio::test]
async fn permit_readiness_and_final_send_recheck_network_admission() {
    for stage in [
        NetworkAdmissionStage::AfterPermit,
        NetworkAdmissionStage::AfterReady,
        NetworkAdmissionStage::BeforeSend,
    ] {
        bounded(async {
            let mut server = Server::new().await;
            let (_monitor, updates, authority) = crate::network_notification_test_source::Updates::start(
                network_snapshot(1, 1, &[1, 2]),
            );
            let platform = PlatformNetwork::default().with_network_authority(authority.clone());
            let pool = network_pool(
                &authority,
                &platform,
                BTreeMap::from([(PathId(1), server.address), (PathId(2), server.address)]),
                GrpcCorePolicy::strict(),
            );
            let (reached, release) = pool.arm_admission_probe(stage);
            let opening = tokio::spawn({
                let pool = pool.clone();
                async move {
                    pool.open(Instant::now() + BOUND, &CancellationToken::new())
                        .await
                }
            });
            reached.await.unwrap();
            updates.publish(network_snapshot(2, 2, &[1, 2]), &authority);
            release.send(()).unwrap();
            let Err(error) = opening.await.unwrap() else {
                panic!("stale parent admitted a new stream")
            };
            assert_eq!(error.kind(), io::ErrorKind::ConnectionAborted);
            assert!(
                server.requests.try_recv().is_err(),
                "old parent accepted new HEADERS after {stage:?}"
            );
            pool.shutdown().await;
            server.close().await;
        })
        .await;
    }
}

#[tokio::test]
async fn late_parent_cannot_publish_or_revive_an_old_view() {
    bounded(async {
        let mut server = Server::new().await;
        let (_monitor, updates, authority) = crate::network_notification_test_source::Updates::start(
            network_snapshot(1, 1, &[1, 2]),
        );
        let platform = PlatformNetwork::default().with_network_authority(authority.clone());
        let (started_tx, started) = oneshot::channel();
        let (release_tx, release) = oneshot::channel();
        let started_tx = Arc::new(Mutex::new(Some(started_tx)));
        let release = Arc::new(Mutex::new(Some(release)));
        let connector: GrpcConnector = {
            let authority = authority.clone();
            let platform = platform.clone();
            let address = server.address;
            Arc::new(move |deadline, cancellation| {
                let started_tx = started_tx.clone();
                let release = release.clone();
                let platform = platform.clone();
                let authority = authority.clone();
                Box::pin(async move {
                    let candidate = authority.begin_candidate().map_err(io::Error::other)?;
                    let check = || {
                        if cancellation.is_cancelled() {
                            Err(crate::PlatformNetworkError::Cancelled)
                        } else if Instant::now() >= deadline {
                            Err(crate::PlatformNetworkError::DeadlineExceeded)
                        } else {
                            Ok(())
                        }
                    };
                    let (socket, lease) = platform
                        .connect_tcp_tokio_event_with_lease_scoped(
                            PlatformNetworkPurpose::RealityTcp,
                            address,
                            None,
                            deadline,
                            check,
                            cancellation.cancelled(),
                            Some(candidate.scope()),
                        )
                        .await
                        .map_err(io::Error::other)?;
                    if let Some(started) = started_tx.lock().unwrap().take() {
                        let _ = started.send(());
                    }
                    let release = release.lock().unwrap().take();
                    if let Some(release) = release {
                        tokio::select! {
                            () = cancellation.cancelled() => return Err(io::ErrorKind::ConnectionAborted.into()),
                            result = release => result.map_err(|_| io::Error::from(io::ErrorKind::BrokenPipe))?,
                        }
                    }
                    Ok((RawIo::with_network_lease(RawIo::Plain(socket), lease), facts()))
                })
            })
        };
        let config = weneed_config_adapter::parse_native_config_json(
            r#"{
                "general":{"schema":{"major":1,"minor":0}},
                "inbound":[{"tag":"socks-in","protocol":"socks","listen":{"address":"127.0.0.1","port":1080}}],
                "outbound":[{
                    "tag":"grpc-out",
                    "protocol":"vless",
                    "server":{"address":"logical-authority.test","port":80},
                    "settings":{"uuid":"00000000-0000-0000-0000-000000000001"},
                    "transport":{
                        "type":"grpc",
                        "settings":{"serviceName":"late-parent","initialWindowBytes":65535}
                    }
                }],
                "route":{"final":"grpc-out"}
            }"#,
        )
        .unwrap();
        let plan = config.outbounds()[0].stream().unwrap().grpc().unwrap();
        let pool = GrpcClientPool::new_with_authority(
            GrpcClientOptions::from_plan(plan, "logical-authority.test", false),
            GrpcCorePolicy::strict(),
            connector,
            authority.clone(),
        );
        let opening = tokio::spawn({
            let pool = pool.clone();
            async move { pool.open(Instant::now() + BOUND, &CancellationToken::new()).await }
        });
        started.await.unwrap();
        updates.publish(network_snapshot(2, 2, &[1, 2]), &authority);
        release_tx.send(()).unwrap();
        let Err(error) = opening.await.unwrap() else {
            panic!("late parent published")
        };
        assert_eq!(error.kind(), io::ErrorKind::ConnectionAborted);
        assert!(pool.0.state.lock().unwrap().parents.is_empty());
        assert!(server.requests.try_recv().is_err());
        pool.shutdown().await;
        server.close().await;
    })
    .await;
}

#[tokio::test]
async fn sequence_only_refreshes_reuse_one_parent_for_long_rpcs() {
    bounded(async {
        let mut server = Server::new().await;
        let authority = NetworkAuthority::from_snapshot(network_snapshot(1, 1, &[1])).unwrap();
        let platform = PlatformNetwork::default().with_network_authority(authority.clone());
        let policy = GrpcCorePolicy {
            max_connections: 2,
            ..GrpcCorePolicy::strict()
        };
        let pool = network_pool(
            &authority,
            &platform,
            BTreeMap::from([(PathId(1), server.address)]),
            policy,
        );
        let mut first = pool
            .open(Instant::now() + BOUND, &CancellationToken::new())
            .await
            .unwrap();
        let first_rpc = server.request().await;
        let first_generation = generation(&mut first);
        authority
            .apply_snapshot(NetworkSourceSnapshot {
                accepted_sequence: 2,
                resolver_view: 1,
                ..network_snapshot(1, 1, &[1])
            })
            .unwrap();
        let mut second = pool
            .open(Instant::now() + BOUND, &CancellationToken::new())
            .await
            .unwrap();
        let second_rpc = server.request().await;
        assert_eq!(generation(&mut second), first_generation);
        authority
            .apply_snapshot(NetworkSourceSnapshot {
                accepted_sequence: 3,
                resolver_view: 1,
                ..network_snapshot(1, 1, &[1])
            })
            .unwrap();
        let mut third = pool
            .open(Instant::now() + BOUND, &CancellationToken::new())
            .await
            .unwrap();
        let third_rpc = server.request().await;
        assert_eq!(generation(&mut third), first_generation);
        authority
            .apply_snapshot(NetworkSourceSnapshot {
                accepted_sequence: 4,
                resolver_view: 1,
                ..network_snapshot(1, 1, &[1])
            })
            .unwrap();
        assert_eq!(pool.snapshot().parent_tasks_started, 1);
        assert_eq!(pool.snapshot().h2_connections_created, 1);
        exchange(first, first_rpc, b"first-long").await;
        exchange(second, second_rpc, b"second-long").await;
        exchange(third, third_rpc, b"third-long").await;
        assert_joined(pool.shutdown().await);
        server.close().await;
    })
    .await;
}

#[tokio::test]
async fn after_candidate_update_cannot_overwrite_a_new_sibling_parent() {
    bounded(async {
        let mut server = Server::new().await;
        let authority = NetworkAuthority::from_snapshot(network_snapshot(1, 1, &[1, 2])).unwrap();
        let platform = PlatformNetwork::default().with_network_authority(authority.clone());
        let pool = network_pool(
            &authority,
            &platform,
            BTreeMap::from([(PathId(1), server.address), (PathId(2), server.address)]),
            GrpcCorePolicy {
                max_connections: 2,
                ..GrpcCorePolicy::strict()
            },
        );
        let (reached, release) = pool.arm_admission_probe(NetworkAdmissionStage::AfterCandidate);
        let old_open = tokio::spawn({
            let pool = pool.clone();
            async move {
                pool.open(Instant::now() + BOUND, &CancellationToken::new())
                    .await
            }
        });
        reached.await.unwrap();
        authority
            .apply_snapshot(network_snapshot(2, 2, &[1, 2]))
            .unwrap();
        let mut sibling = pool
            .open(Instant::now() + BOUND, &CancellationToken::new())
            .await
            .unwrap();
        let sibling_rpc = server.request().await;
        let sibling_generation = generation(&mut sibling);
        release.send(()).unwrap();
        let Err(error) = old_open.await.unwrap() else {
            panic!("old candidate admitted a stream after its dependency changed")
        };
        assert_eq!(error.kind(), io::ErrorKind::ConnectionAborted);
        let current = pool.0.state.lock().unwrap().parents.first().cloned().unwrap();
        assert_eq!(current.generation, sibling_generation);
        drop(current);
        assert!(server.requests.try_recv().is_err());
        exchange(sibling, sibling_rpc, b"current-sibling").await;
        assert_joined(pool.shutdown().await);
        assert_eq!(authority.snapshot().active_leases, 0);
        server.close().await;
    })
    .await;
}

#[tokio::test]
async fn after_candidate_stop_cannot_publish_or_admit_the_old_parent() {
    bounded(async {
        let mut server = Server::new().await;
        let authority = NetworkAuthority::from_snapshot(network_snapshot(1, 1, &[1])).unwrap();
        let platform = PlatformNetwork::default().with_network_authority(authority.clone());
        let pool = network_pool(
            &authority,
            &platform,
            BTreeMap::from([(PathId(1), server.address)]),
            GrpcCorePolicy::strict(),
        );
        let (reached, release) = pool.arm_admission_probe(NetworkAdmissionStage::AfterCandidate);
        let old_open = tokio::spawn({
            let pool = pool.clone();
            async move {
                pool.open(Instant::now() + BOUND, &CancellationToken::new())
                    .await
            }
        });
        reached.await.unwrap();
        authority.stop();
        release.send(()).unwrap();
        let Err(error) = old_open.await.unwrap() else {
            panic!("stopped authority published a parent")
        };
        assert_eq!(error.kind(), io::ErrorKind::ConnectionAborted);
        let current = pool
            .0
            .state
            .lock()
            .unwrap()
            .parents
            .first()
            .cloned()
            .expect("the weak contract may briefly retain the invalidated current");
        let lease = current.network_lease.as_ref().unwrap();
        assert!(lease.is_cancelled());
        assert!(authority.admit_follow_default(lease).is_err());
        assert!(!current.accepting.load(Ordering::Acquire));
        drop(current);
        assert!(server.requests.try_recv().is_err());
        let stopped = pool.shutdown().await;
        assert_joined(stopped);
        assert_eq!(stopped.physical_connections, 0);
        assert_eq!(authority.snapshot().active_leases, 0);
        server.close().await;
    })
    .await;
}

#[tokio::test]
async fn after_candidate_path_invalidation_cannot_admit_the_old_parent() {
    bounded(async {
        let mut server = Server::new().await;
        let authority = NetworkAuthority::from_snapshot(network_snapshot(1, 1, &[1, 2])).unwrap();
        let platform = PlatformNetwork::default().with_network_authority(authority.clone());
        let pool = network_pool(
            &authority,
            &platform,
            BTreeMap::from([(PathId(1), server.address), (PathId(2), server.address)]),
            GrpcCorePolicy::strict(),
        );
        let (reached, release) = pool.arm_admission_probe(NetworkAdmissionStage::AfterCandidate);
        let old_open = tokio::spawn({
            let pool = pool.clone();
            async move {
                pool.open(Instant::now() + BOUND, &CancellationToken::new())
                    .await
            }
        });
        reached.await.unwrap();
        let outcome = authority
            .apply_snapshot(NetworkSourceSnapshot {
                resolver_view: 1,
                ..network_snapshot(2, 2, &[2])
            })
            .unwrap();
        assert_eq!(outcome.invalidated_paths, vec![PathId(1)]);
        release.send(()).unwrap();
        let Err(error) = old_open.await.unwrap() else {
            panic!("invalidated path admitted a new stream")
        };
        assert_eq!(error.kind(), io::ErrorKind::ConnectionAborted);
        let stale = pool
            .0
            .state
            .lock()
            .unwrap()
            .parents
            .first()
            .cloned()
            .expect("the weak contract may briefly retain the invalidated current");
        let lease = stale.network_lease.as_ref().unwrap();
        assert!(lease.is_cancelled());
        assert!(authority.admit_follow_default(lease).is_err());
        assert!(!stale.accepting.load(Ordering::Acquire));
        drop(stale);
        assert!(server.requests.try_recv().is_err());

        let current = pool
            .open(Instant::now() + BOUND, &CancellationToken::new())
            .await
            .unwrap();
        let current_rpc = server.request().await;
        exchange(current, current_rpc, b"new-path").await;
        let finished = pool.shutdown().await;
        assert_joined(finished);
        assert_eq!(finished.physical_connections, 0);
        assert_eq!(authority.snapshot().active_leases, 0);
        server.close().await;
    })
    .await;
}

#[tokio::test]
async fn after_candidate_update_cannot_replace_a_valid_new_attempt() {
    bounded(async {
        let mut server = Server::new().await;
        let authority = NetworkAuthority::from_snapshot(network_snapshot(1, 1, &[1, 2])).unwrap();
        let platform = PlatformNetwork::default().with_network_authority(authority.clone());
        let pool = network_pool(
            &authority,
            &platform,
            BTreeMap::from([(PathId(1), server.address), (PathId(2), server.address)]),
            GrpcCorePolicy {
                max_connections: 2,
                ..GrpcCorePolicy::strict()
            },
        );
        let (old_reached, old_release) =
            pool.arm_admission_probe(NetworkAdmissionStage::AfterCandidate);
        let old_open = tokio::spawn({
            let pool = pool.clone();
            async move {
                pool.open(Instant::now() + BOUND, &CancellationToken::new())
                    .await
            }
        });
        old_reached.await.unwrap();
        authority
            .apply_snapshot(NetworkSourceSnapshot {
                resolver_view: 1,
                ..network_snapshot(2, 2, &[1, 2])
            })
            .unwrap();

        let (new_reached, new_release) =
            pool.arm_admission_probe(NetworkAdmissionStage::AfterCandidate);
        let new_open = tokio::spawn({
            let pool = pool.clone();
            async move {
                pool.open(Instant::now() + BOUND, &CancellationToken::new())
                    .await
            }
        });
        new_reached.await.unwrap();
        let new_attempt = pool.0.state.lock().unwrap().connecting.clone().unwrap();
        assert_eq!(new_attempt.scope, Some(authority.resolver_scope()));

        old_release.send(()).unwrap();
        let Err(error) = old_open.await.unwrap() else {
            panic!("old attempt replaced a valid new attempt")
        };
        assert_eq!(error.kind(), io::ErrorKind::ConnectionAborted);
        assert!(Arc::ptr_eq(
            pool.0.state.lock().unwrap().connecting.as_ref().unwrap(),
            &new_attempt
        ));
        assert!(pool.0.state.lock().unwrap().parents.is_empty());
        assert!(server.requests.try_recv().is_err());

        new_release.send(()).unwrap();
        let current = new_open.await.unwrap().unwrap();
        drop(new_attempt);
        let current_rpc = server.request().await;
        exchange(current, current_rpc, b"new-attempt").await;
        let finished = pool.shutdown().await;
        assert_joined(finished);
        assert_eq!(finished.physical_connections, 0);
        assert_eq!(authority.snapshot().active_leases, 0);
        server.close().await;
    })
    .await;
}

#[tokio::test]
async fn saturated_local_permit_rejects_waiter_on_network_change_without_old_headers() {
    bounded(async {
        let mut server = Server::new().await;
        let authority = NetworkAuthority::from_snapshot(network_snapshot(1, 1, &[1, 2])).unwrap();
        let platform = PlatformNetwork::default().with_network_authority(authority.clone());
        let pool = network_pool(
            &authority,
            &platform,
            BTreeMap::from([(PathId(1), server.address), (PathId(2), server.address)]),
            GrpcCorePolicy {
                max_streams_per_connection: 1,
                ..GrpcCorePolicy::strict()
            },
        );
        let mut first = pool
            .open(Instant::now() + BOUND, &CancellationToken::new())
            .await
            .unwrap();
        let first_generation = generation(&mut first);
        let first_rpc = server.request().await;
        let old_parent = pool.0.state.lock().unwrap().parents.first().cloned().unwrap();
        let (pending, observed) = oneshot::channel();
        let waiting = tokio::spawn({
            let pool = pool.clone();
            async move {
                observed_pending(
                    pool.open(Instant::now() + BOUND, &CancellationToken::new()),
                    pending,
                )
                .await
            }
        });
        observed.await.unwrap();
        wait_until(|| pool.snapshot().pending_admission == 1).await;
        assert!(server.requests.try_recv().is_err());

        authority
            .apply_snapshot(NetworkSourceSnapshot {
                resolver_view: 1,
                ..network_snapshot(2, 2, &[1, 2])
            })
            .unwrap();
        let old_lease = old_parent.network_lease.as_ref().unwrap();
        assert!(
            !old_lease.is_cancelled(),
            "selection-only change must retain the existing RPC lease"
        );
        assert!(authority.admit_follow_default(old_lease).is_err());
        let waiting = tokio::time::timeout(Duration::from_secs(1), waiting)
            .await
            .expect("local permit waiter was not woken by the network change")
            .unwrap();
        let Err(error) = waiting else {
            panic!("saturated stale parent admitted a new RPC")
        };
        assert_eq!(error.kind(), io::ErrorKind::ConnectionAborted);
        assert_eq!(pool.snapshot().pending_admission, 0);
        assert!(
            server.requests.try_recv().is_err(),
            "old parent emitted a second HEADERS"
        );

        exchange(first, first_rpc, b"retained-first").await;
        drop(old_parent);
        let mut second = pool
            .open(Instant::now() + BOUND, &CancellationToken::new())
            .await
            .unwrap();
        assert!(generation(&mut second) > first_generation);
        let second_rpc = server.request().await;
        exchange(second, second_rpc, b"new-second").await;
        let finished = pool.shutdown().await;
        assert_joined(finished);
        assert_eq!(finished.physical_connections, 0);
        assert_eq!(authority.snapshot().active_leases, 0);
        server.close().await;
    })
    .await;
}

fn error_has_path_lease_invalidation(error: &io::Error) -> bool {
    let mut source: &(dyn std::error::Error + 'static) = error;
    for _ in 0..16 {
        if source.is::<crate::vless_raw_state::NetworkPathLeaseInvalidated>() {
            return true;
        }
        let Some(next) = source
            .downcast_ref::<io::Error>()
            .and_then(io::Error::get_ref)
            .map(|inner| inner as &(dyn std::error::Error + 'static))
            .or_else(|| {
                source
                    .downcast_ref::<Arc<io::Error>>()
                    .map(|inner| inner.as_ref() as &(dyn std::error::Error + 'static))
            })
            .or_else(|| source.source())
        else {
            return false;
        };
        source = next;
    }
    false
}

#[tokio::test]
async fn grpc_stream_rejects_a_revoked_lease_before_token_notification() {
    bounded(async {
        let mut server = Server::new().await;
        let authority = NetworkAuthority::from_snapshot(network_snapshot(1, 1, &[1]))
            .expect("initial network snapshot");
        let platform = PlatformNetwork::default().with_network_authority(authority.clone());
        let pool = network_pool(
            &authority,
            &platform,
            BTreeMap::from([(PathId(1), server.address)]),
            GrpcCorePolicy::strict(),
        );
        let mut client = pool.open(Instant::now() + BOUND, &CancellationToken::new())
            .await.expect("active gRPC stream");
        let server_stream = server.request().await.stream();
        let lease = client.network_lease().expect("published path").clone();
        let (entered, release) = lease.arm_cancellation_probe_for_test();
        let stop = authority.clone();
        let worker = std::thread::spawn(move || stop.stop());
        entered.recv_timeout(BOUND).expect("authority revocation");
        assert!(!lease.is_cancelled());
        let error = client.write(b"stale").await.expect_err("no stale gRPC submission");
        assert!(error_has_path_lease_invalidation(&error), "{error:?}");
        release.send(()).expect("finish stop");
        worker.join().expect("authority worker");
        drop((lease, client, server_stream));
        assert_joined(pool.shutdown().await);
        assert_eq!(authority.snapshot().active_leases, 0);
        server.close().await;
    }).await;
}

#[tokio::test]
async fn invalidated_path_lease_preserves_typed_cancellation_on_active_grpc_stream() {
    bounded(async {
        let mut server = Server::new().await;
        let authority = NetworkAuthority::from_snapshot(network_snapshot(1, 1, &[1]))
            .expect("initial snapshot should be accepted");
        let platform = PlatformNetwork::default().with_network_authority(authority.clone());
        let pool = network_pool(
            &authority,
            &platform,
            BTreeMap::from([(PathId(1), server.address)]),
            GrpcCorePolicy::strict(),
        );
        let mut client = pool
            .open(Instant::now() + BOUND, &CancellationToken::new())
            .await
            .expect("initial gRPC stream should open");
        let mut server_stream = server.request().await.stream();
        client
            .write_all(b"ready")
            .await
            .expect("client ping write should succeed");
        client.flush().await.expect("client ping flush should succeed");
        let mut ping = [0u8; 5];
        server_stream
            .read_exact(&mut ping)
            .await
            .expect("server should receive initial ping");
        assert_eq!(&ping, b"ready");
        server_stream
            .write_all(b"ack")
            .await
            .expect("server ack write should succeed");
        server_stream
            .flush()
            .await
            .expect("server ack flush should succeed");
        let mut ack = [0u8; 3];
        client
            .read_exact(&mut ack)
            .await
            .expect("client should receive response headers and ack");
        assert_eq!(&ack, b"ack");

        let (pending, observed) = oneshot::channel();
        let reading = tokio::spawn(async move {
            let result = observed_pending(client.read_u8(), pending).await;
            (client, result)
        });
        observed
            .await
            .expect("active gRPC read must park before lease stop");
        authority.stop();

        let (client, result) = reading.await.expect("reader task should finish cleanly");
        let error = result.expect_err("stopped path lease must abort active gRPC read");
        assert_eq!(error.kind(), io::ErrorKind::ConnectionAborted);
        assert!(
            matches!(
                error
                    .get_ref()
                    .and_then(|cause| cause.downcast_ref::<Arc<GrpcIoError>>())
                    .map(Arc::as_ref),
                Some(GrpcIoError::PathLeaseInvalidated)
            ),
            "expected GrpcIoError::PathLeaseInvalidated, got {error:?}"
        );
        assert!(
            error_has_path_lease_invalidation(&error),
            "error source chain must retain NetworkPathLeaseInvalidated: {error:?}"
        );
        let classified = crate::vless_raw_state::VlessRawFailure::io(
            crate::vless_raw_state::VlessRawPhase::Read,
            &error,
        );
        assert_eq!(
            classified.kind,
            crate::vless_raw_state::VlessRawFailureKind::Cancelled
        );

        drop(client);
        drop(server_stream);
        let finished = pool.shutdown().await;
        assert_joined(finished);
        assert_eq!(finished.physical_connections, 0);
        assert_eq!(authority.snapshot().active_leases, 0);
        server.close().await;
    })
    .await;
}

#[tokio::test]
async fn active_path_lease_preserves_connection_and_reset_errors_on_grpc_stream() {
    bounded(async {
        let mut server = Server::new().await;
        let authority = NetworkAuthority::from_snapshot(network_snapshot(1, 1, &[1]))
            .expect("initial snapshot should be accepted");
        let platform = PlatformNetwork::default().with_network_authority(authority.clone());
        let pool = network_pool(
            &authority,
            &platform,
            BTreeMap::from([(PathId(1), server.address)]),
            GrpcCorePolicy::strict(),
        );

        // Case 1: genuine peer RST_STREAM with an active path lease must stay Reset.
        let mut reset_client = pool
            .open(Instant::now() + BOUND, &CancellationToken::new())
            .await
            .expect("first gRPC stream should open");
        let parent_notice = server
            .parents
            .recv()
            .await
            .expect("server should report parent connection");
        let mut reset_rpc = server.request().await;
        let (pending, observed) = oneshot::channel();
        let reset_reading = tokio::spawn(async move {
            let result = observed_pending(reset_client.read_u8(), pending).await;
            (reset_client, result)
        });
        observed
            .await
            .expect("reset stream read must park before peer reset");
        reset_rpc.respond.send_reset(h2::Reason::INTERNAL_ERROR);
        let (reset_client, reset_result) = reset_reading
            .await
            .expect("reset reader task should finish cleanly");
        let reset_error = reset_result.expect_err("peer RST_STREAM must fail gRPC read");
        assert!(!error_has_path_lease_invalidation(&reset_error));
        let reset_failure = crate::vless_raw_state::VlessRawFailure::io(
            crate::vless_raw_state::VlessRawPhase::Read,
            &reset_error,
        );
        assert_eq!(
            reset_failure.kind,
            crate::vless_raw_state::VlessRawFailureKind::Grpc(crate::GrpcFailureKind::Reset(
                u32::from(h2::Reason::INTERNAL_ERROR),
            ))
        );
        drop((reset_client, reset_rpc));

        // Case 2: genuine peer TCP drop with an active path lease must stay Connection.
        let mut conn_client = pool
            .open(Instant::now() + BOUND, &CancellationToken::new())
            .await
            .expect("second gRPC stream should open on same parent");
        let mut conn_server = server.request().await.stream();
        conn_client
            .write_all(b"hi")
            .await
            .expect("client write should succeed");
        conn_client.flush().await.expect("client flush should succeed");
        let mut req = [0u8; 2];
        conn_server
            .read_exact(&mut req)
            .await
            .expect("server should receive request");
        conn_server
            .write_all(b"ok")
            .await
            .expect("server write should succeed");
        conn_server.flush().await.expect("server flush should succeed");
        let mut resp = [0u8; 2];
        conn_client
            .read_exact(&mut resp)
            .await
            .expect("client should receive response");
        let (pending, observed) = oneshot::channel();
        let conn_reading = tokio::spawn(async move {
            let result = observed_pending(conn_client.read_u8(), pending).await;
            (conn_client, result)
        });
        observed
            .await
            .expect("connection stream read must park before peer TCP reset");
        let _ = parent_notice.reset_tcp().await;
        let (conn_client, conn_result) = conn_reading
            .await
            .expect("connection reader task should finish cleanly");
        let conn_error = conn_result.expect_err("peer TCP drop must fail gRPC read");
        assert!(!error_has_path_lease_invalidation(&conn_error));
        let conn_failure = crate::vless_raw_state::VlessRawFailure::io(
            crate::vless_raw_state::VlessRawPhase::Read,
            &conn_error,
        );
        assert_eq!(
            conn_failure.kind,
            crate::vless_raw_state::VlessRawFailureKind::Grpc(crate::GrpcFailureKind::Connection)
        );

        drop((conn_client, conn_server));
        let finished = pool.shutdown().await;
        assert_joined(finished);
        assert_eq!(finished.physical_connections, 0);
        assert_eq!(authority.snapshot().active_leases, 0);
        server.close().await;
    })
    .await;
}
