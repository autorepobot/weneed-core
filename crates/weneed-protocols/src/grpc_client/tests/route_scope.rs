// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Old routing-DNS decisions cannot borrow a healthy new-view gRPC parent.
//! Each probe preserves the current parent and checks remote HEADERS counts.
use super::network_evolution::{network_pool, network_snapshot};
use super::*;
use weneed_platform_net::network_authority::PathId;
use crate::network_notification_test_source::Updates;
use crate::{NetworkAdmissionError, PlatformNetwork};
use std::collections::BTreeMap;

#[allow(
    clippy::too_many_lines,
    reason = "one live old RPC and one healthy current parent distinguish route-scope refusal from stale-parent refusal"
)]
async fn stale_route_scope_rejected_on_healthy_current_parent(stage: NetworkAdmissionStage) {
    bounded(async {
        let mut first_server = Server::new().await;
        let mut second_server = Server::new().await;
        let (_monitor, updates, authority) = Updates::start(network_snapshot(1, 1, &[1, 2]));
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
        let old_route_scope = authority.resolver_scope();
        let mut old_stream = pool
            .open(Instant::now() + BOUND, &CancellationToken::new())
            .await
            .unwrap();
        let old_generation = generation(&mut old_stream);
        let old_rpc = first_server.request().await;

        // The production source/reducer/worker publishes B before the stale
        // route is offered to the pool. Parent B is already healthy/current;
        // merely rejecting an old parent would not make this test pass.
        updates.publish(network_snapshot(2, 2, &[1, 2]), &authority);
        let current_scope = authority.resolver_scope();
        assert_ne!(old_route_scope, current_scope);
        let mut current_stream = pool
            .open(Instant::now() + BOUND, &CancellationToken::new())
            .await
            .unwrap();
        let current_generation = generation(&mut current_stream);
        assert!(current_generation > old_generation);
        let current_rpc = second_server.request().await;
        let current_parent = pool.0.state.lock().unwrap().parents.first().cloned().unwrap();
        assert_eq!(current_parent.network_lease.as_ref().unwrap().scope(), current_scope);
        pool.admit_parent(&current_parent).unwrap();
        assert_eq!(pool.snapshot().streams_opened, 2);

        let (reached, release) = pool.arm_admission_probe(stage);
        let opening = tokio::spawn({
            let pool = pool.clone();
            async move {
                pool.open_at_scoped(
                    Instant::now() + BOUND,
                    None,
                    &CancellationToken::new(),
                    Some(old_route_scope),
                )
                .await
            }
        });
        assert_eq!(reached.await.unwrap(), stage);
        pool.admit_parent(&current_parent).unwrap();
        release.send(()).unwrap();
        let Err(error) = opening.await.unwrap() else {
            panic!("old routing scope admitted on healthy current parent after {stage:?}")
        };
        assert_eq!(error.kind(), io::ErrorKind::ConnectionAborted);
        assert_eq!(
            error.get_ref().and_then(|source| source.downcast_ref::<NetworkAdmissionError>()),
            Some(&NetworkAdmissionError::StaleResolverScope),
            "route dependency must be the refusal source after {stage:?}: {error:?}",
        );
        let rejected = pool.snapshot();
        assert_eq!(rejected.streams_opened, 2, "no local HEADERS allocation");
        assert_eq!(rejected.active_streams, 2, "existing RPC owners remain live");
        assert_eq!(rejected.pending_admission, 0);
        assert_eq!(rejected.pending_stream_reservations, 0);
        assert_eq!(second_server.counters.requests.load(Ordering::Acquire), 1);
        assert!(second_server.requests.try_recv().is_err(), "stale route emitted remote HEADERS");
        pool.admit_parent(&current_parent).unwrap();
        assert!(current_parent.accepting.load(Ordering::Acquire));
        assert!(Arc::ptr_eq(&current_parent, pool.0.state.lock().unwrap().parents.first().unwrap()));

        // A fresh route uses that very same parent. Its request is also a
        // remote H2 ordering barrier, and neither old nor current business is
        // cancelled by rejecting the stale logical request.
        let mut fresh = pool
            .open_at_scoped(
                Instant::now() + BOUND,
                None,
                &CancellationToken::new(),
                Some(current_scope),
            )
            .await
            .unwrap();
        assert_eq!(generation(&mut fresh), current_generation);
        let fresh_rpc = second_server.request().await;
        assert_eq!(pool.snapshot().h2_connections_created, 2);
        assert_eq!(pool.snapshot().streams_opened, 3);
        exchange(fresh, fresh_rpc, b"fresh-route-same-healthy-parent").await;
        exchange(current_stream, current_rpc, b"current-parent-retained").await;
        exchange(old_stream, old_rpc, b"old-path-stream-retained").await;
        assert_eq!(first_server.counters.requests.load(Ordering::Acquire), 1);
        assert_eq!(second_server.counters.requests.load(Ordering::Acquire), 2);
        drop(current_parent);
        let finished = pool.shutdown().await;
        assert_joined(finished);
        assert_eq!(finished.physical_connections, 0);
        assert_eq!(finished.pending_admission, 0);
        assert_eq!(finished.pending_stream_reservations, 0);
        assert_eq!(authority.snapshot().active_leases, 0);
        eprintln!("ROUTE_SCOPE_GATE stage={stage:?} old_route_rejected=true healthy_current_parent_reused=true remote_headers_first=1 remote_headers_second=2 snapshot={finished:?}");
        first_server.close().await;
        second_server.close().await;
    })
    .await;
}

#[tokio::test]
async fn stale_route_scope_current_parent_after_permit_is_rejected() {
    stale_route_scope_rejected_on_healthy_current_parent(NetworkAdmissionStage::AfterPermit).await;
}

#[tokio::test]
async fn stale_route_scope_current_parent_after_ready_is_rejected() {
    stale_route_scope_rejected_on_healthy_current_parent(NetworkAdmissionStage::AfterReady).await;
}

#[tokio::test]
async fn stale_route_scope_current_parent_before_send_is_rejected() {
    stale_route_scope_rejected_on_healthy_current_parent(NetworkAdmissionStage::BeforeSend).await;
}
