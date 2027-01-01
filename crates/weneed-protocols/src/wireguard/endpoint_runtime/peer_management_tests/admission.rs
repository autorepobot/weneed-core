// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Registration follows the policy lease, including teardown with no new arrivals.
use super::{AdmissionFailure, Arc, CancellationToken, Fixture, FlowKind};
use crate::connection_policy::PolicyRejectReason;
use std::sync::atomic::Ordering;

#[tokio::test]
async fn admission_tracks_every_flow_past_the_old_peer_limit() {
    let mut fixture = Fixture::new(true, 4100);
    let mut sessions = Vec::new();
    let mut flows = Vec::new();
    for _ in 0..4097 {
        let cancel = CancellationToken::new();
        sessions.push(
            fixture
                .admit(cancel.clone())
                .expect("policy and stream capacity"),
        );
        flows.push(cancel);
    }
    assert_eq!(fixture.registrations(), 4097);
    assert_eq!(fixture.endpoint.streams.occupied(), 4097);
    let edit = fixture
        .manager
        .prepare_endpoint_kick("wg-local", &fixture.peer.account_id)
        .expect("kick");
    let mut future = Box::pin(edit.execute(|| Some(|| (1, false))));
    assert!(
        future
            .as_mut()
            .poll(&mut std::task::Context::from_waker(std::task::Waker::noop()))
            .is_pending()
    );
    fixture.device.execute().await;
    let (_, _, (_, _, count)) = future.await.expect("confirmed");
    assert_eq!(count, 4097);
    assert!(flows.iter().all(CancellationToken::is_cancelled));
    assert_eq!(fixture.registrations(), 0);
    assert_eq!(
        fixture.endpoint.streams.occupied(),
        4097,
        "workers have not exited yet"
    );
    drop(sessions);
    assert_eq!(fixture.endpoint.streams.occupied(), 0);
    fixture.shutdown().await;
}

#[tokio::test]
async fn a_finished_flow_needs_no_new_arrival_to_release_its_registration() {
    let fixture = Fixture::new(true, 1);
    let flow = fixture.admit(CancellationToken::new()).expect("admitted");
    assert_eq!(fixture.registrations(), 1);
    drop(flow);
    assert_eq!(fixture.registrations(), 0, "no subsequent flow needed");
    assert_eq!(fixture.endpoint.streams.occupied(), 0);
    fixture.shutdown().await;
}

#[tokio::test]
async fn exhausted_admission_budget_keeps_the_first_registration_intact() {
    let fixture = Fixture::new(true, 1);
    let first = CancellationToken::new();
    let flow = fixture.admit(first.clone()).expect("last available permit");
    assert!(matches!(
        fixture.admit(CancellationToken::new()),
        Err(AdmissionFailure::StreamBudget)
    ));
    assert_eq!(
        fixture.endpoint.capacity_rejections.load(Ordering::Relaxed),
        1
    );
    assert_eq!(fixture.registrations(), 1);
    assert!(!first.is_cancelled());
    drop(flow);
    let reused = fixture
        .admit(CancellationToken::new())
        .expect("reclaimed permit");
    assert_eq!(fixture.registrations(), 1);
    drop(reused);
    assert_eq!(fixture.registrations(), 0);
    fixture.shutdown().await;
}

#[tokio::test]
async fn peer_policy_refusal_releases_a_reserved_stream_without_removing_existing_flows() {
    let fixture = Fixture::with_limits(true, 5, 1);
    let live = CancellationToken::new();
    let held = fixture
        .admit_kind(live.clone(), FlowKind::Icmp)
        .expect("admitted echo");
    assert!(matches!(
        fixture.admit(CancellationToken::new()),
        Err(AdmissionFailure::Policy(
            PolicyRejectReason::MaxUserConnectionsExceeded
        ))
    ));
    assert_eq!(fixture.registrations(), 1);
    assert_eq!(fixture.endpoint.streams.occupied(), 0);
    assert!(!live.is_cancelled());
    drop(held);
    let next = fixture
        .admit(CancellationToken::new())
        .expect("released account slot");
    drop(next);
    assert_eq!(fixture.registrations(), 0);
    let stopped = CancellationToken::new();
    stopped.cancel();
    assert!(matches!(
        fixture.admit(stopped),
        Err(AdmissionFailure::Cancelled)
    ));
    assert_eq!(fixture.registrations(), 0);
    fixture.shutdown().await;
}

#[cfg(feature = "udp-relay")]
#[tokio::test]
async fn peer_udp_budgets_roll_back_a_partial_reservation() {
    let fixture = Fixture::new(true, 3);
    let global = &fixture
        .endpoint
        .resource_budgets
        .as_ref()
        .expect("global quota")
        .udp_sessions;
    let local = fixture
        .endpoint
        .udp_sessions
        .as_ref()
        .expect("endpoint quota");
    let first = fixture
        .admit_kind(CancellationToken::new(), FlowKind::Udp)
        .expect("first UDP session");
    assert!(matches!(
        fixture.admit_kind(CancellationToken::new(), FlowKind::Udp),
        Err(AdmissionFailure::EndpointDatagramBudget)
    ));
    assert_eq!(
        (global.occupied(), local.occupied(), fixture.registrations()),
        (1, 1, 1)
    );
    global.set_limit(1);
    assert!(matches!(
        fixture.admit_kind(CancellationToken::new(), FlowKind::Udp),
        Err(AdmissionFailure::CoreDatagramBudget)
    ));
    assert_eq!(
        (global.occupied(), local.occupied(), fixture.registrations()),
        (1, 1, 1)
    );
    drop(first);
    assert_eq!(
        (global.occupied(), local.occupied(), fixture.registrations()),
        (0, 0, 0)
    );
    let reused = fixture
        .admit_kind(CancellationToken::new(), FlowKind::Udp)
        .expect("reused UDP quota");
    drop(reused);
    assert_eq!((global.occupied(), local.occupied()), (0, 0));
    fixture.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn admission_retirement_and_kick_have_a_single_consistent_cutoff() {
    let mut fixture = Fixture::new(true, 4);
    for _ in 0..32 {
        let old = CancellationToken::new();
        let held = fixture.admit(old.clone()).expect("first");
        let fresh = CancellationToken::new();
        let gate = Arc::new(tokio::sync::Barrier::new(3));
        let starter = Arc::clone(&gate);
        let endpoint = Arc::clone(&fixture.endpoint);
        let token = fresh.clone();
        let peer_id = fixture.device.peer_id;
        let admission = tokio::spawn(async move {
            starter.wait().await;
            endpoint.admit_inbound_peer(peer_id, [10, 99, 0, 2].into(), token, FlowKind::Tcp)
        });
        let closer = Arc::clone(&gate);
        let release = tokio::spawn(async move {
            closer.wait().await;
            drop(held);
        });
        let kick = Fixture::submit(
            fixture
                .endpoint
                .reserve_edit()
                .expect("kick slot")
                .kick(&fixture.peer.account_id),
        );
        gate.wait().await;
        fixture.device.execute().await;
        let count = kick.wait(super::BOUND).await.expect("committed");
        let next = admission
            .await
            .expect("admission task")
            .expect("new live flow");
        release.await.expect("release task");
        assert_eq!(
            count,
            usize::from(old.is_cancelled()) + usize::from(fresh.is_cancelled())
        );
        let remaining = usize::from(!fresh.is_cancelled());
        assert_eq!(fixture.registrations(), remaining);
        let again = Fixture::submit(
            fixture
                .endpoint
                .reserve_edit()
                .expect("repeat slot")
                .kick(&fixture.peer.account_id),
        );
        fixture.device.execute().await;
        assert_eq!(again.wait(super::BOUND).await, Ok(remaining));
        assert!(fresh.is_cancelled());
        drop(next);
        assert_eq!(fixture.registrations(), 0);
        assert_eq!(fixture.endpoint.streams.occupied(), 0);
    }
    fixture.shutdown().await;
}

#[cfg(feature = "udp-relay")]
#[tokio::test]
async fn mixed_transports_keep_their_own_permits_until_the_cancelled_workers_exit() {
    let mut fixture = Fixture::new(true, 4);
    let stream = CancellationToken::new();
    let datagram = CancellationToken::new();
    let echo = CancellationToken::new();
    let tcp = fixture.admit(stream.clone()).expect("TCP");
    let udp = fixture
        .admit_kind(datagram.clone(), FlowKind::Udp)
        .expect("UDP");
    let icmp = fixture
        .admit_kind(echo.clone(), FlowKind::Icmp)
        .expect("ICMP");
    assert_eq!(fixture.registrations(), 3);
    assert!(udp.policy.eviction_cancel().same_authority(&datagram));
    assert!(icmp.policy.eviction_cancel().same_authority(&echo));
    assert!(tcp.policy.eviction_cancel().same_authority(&stream));
    datagram.cancel();
    let kick = Fixture::submit(
        fixture
            .endpoint
            .reserve_edit()
            .expect("kick")
            .kick(&fixture.peer.account_id),
    );
    fixture.device.execute().await;
    assert_eq!(kick.wait(super::BOUND).await, Ok(2));
    assert!(echo.is_cancelled() && stream.is_cancelled());
    assert_eq!(fixture.registrations(), 0);
    let capacity = || {
        (
            fixture.endpoint.streams.occupied(),
            fixture
                .endpoint
                .udp_sessions
                .as_ref()
                .expect("endpoint budget")
                .occupied(),
            fixture
                .endpoint
                .resource_budgets
                .as_ref()
                .expect("core budget")
                .udp_sessions
                .occupied(),
        )
    };
    assert_eq!(capacity(), (1, 1, 1));
    drop((tcp, icmp));
    assert_eq!(capacity(), (0, 1, 1));
    drop(udp);
    assert_eq!(capacity(), (0, 0, 0));
    fixture.shutdown().await;
}

#[tokio::test]
async fn an_unknown_device_identity_returns_every_tentative_permit() {
    let fixture = Fixture::new(true, 1);
    let stale = fixture.device.peer_id.wrapping_add(1);
    let check = |kind| {
        assert!(matches!(
            fixture.endpoint.admit_inbound_peer(
                stale,
                [10, 99, 0, 2].into(),
                CancellationToken::new(),
                kind,
            ),
            Err(AdmissionFailure::UnknownPeer)
        ));
    };
    check(FlowKind::Tcp);
    assert_eq!(fixture.endpoint.streams.occupied(), 0);
    #[cfg(feature = "udp-relay")]
    {
        check(FlowKind::Udp);
        assert_eq!(
            fixture
                .endpoint
                .resource_budgets
                .as_ref()
                .expect("global quota")
                .udp_sessions
                .occupied(),
            0
        );
        assert_eq!(
            fixture
                .endpoint
                .udp_sessions
                .as_ref()
                .expect("endpoint quota")
                .occupied(),
            0
        );
    }
    assert_eq!(fixture.registrations(), 0);
    fixture.shutdown().await;
}
