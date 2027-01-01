// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Admission must release both the peer and policy tables before waking a retired flow.
use super::{
    AdmissionFailure, Arc, CancellationToken, Fixture, FlowKind, NoDns, WireguardEndpointRuntime,
};
use crate::connection_policy::PolicyRejectReason;
use std::sync::{Weak, mpsc};
use std::task::{Context, Wake, Waker};

struct CheckTables {
    endpoint: Weak<WireguardEndpointRuntime>,
    observations: mpsc::Sender<(bool, bool)>,
}

impl Wake for CheckTables {
    fn wake(self: Arc<Self>) {
        let endpoint = self.endpoint.upgrade().expect("live endpoint");
        let peers = endpoint.peers.try_lock().is_ok();
        let policy = endpoint.policy_enforcer.peer_table_available();
        self.observations
            .send((peers, policy))
            .expect("record observation");
    }
}

async fn apply_metadata(fixture: &mut Fixture, patch: &[u8], version: u64) {
    let request = weneed_config_adapter::parse_api_user_patch_request(patch).expect("peer patch");
    let edit = fixture
        .manager
        .prepare_endpoint_patch("wg-local", &fixture.peer.account_id, &request)
        .expect("prepared change");
    let mut operation = Box::pin(edit.execute(move || Some(move || (version, true))));
    assert!(
        operation
            .as_mut()
            .poll(&mut Context::from_waker(Waker::noop()))
            .is_pending()
    );
    fixture.device.execute().await;
    assert_eq!(operation.await.expect("committed").2.kicked_sessions, 0);
}

async fn allow_test_sources(fixture: &mut Fixture) {
    apply_metadata(
        fixture,
        br#"{"allowedIps":["10.99.0.2/32","10.99.0.3/32","10.99.0.4/32"]}"#,
        2,
    )
    .await;
}

#[tokio::test]
async fn evicted_peer_flow_wakes_after_releasing_both_admission_tables() {
    let mut fixture = Fixture::with_policy(
        true,
        3,
        &serde_json::json!({
            "maxUserConnections": 1,
            "ipLimit": {"maxIps": 1, "action": "evictOldest", "graceSecs": 0}
        }),
        Arc::new(NoDns),
    );
    allow_test_sources(&mut fixture).await;
    let token = CancellationToken::new();
    let previous = fixture.admit(token.clone()).expect("first IP");
    let (observations, observed) = mpsc::channel();
    let waker = Waker::from(Arc::new(CheckTables {
        endpoint: Arc::downgrade(&fixture.endpoint),
        observations,
    }));
    let mut retirement = Box::pin(token.cancelled());
    assert!(
        retirement
            .as_mut()
            .poll(&mut Context::from_waker(&waker))
            .is_pending()
    );
    let replacement = CancellationToken::new();
    let current = fixture
        .endpoint
        .admit_inbound_peer(
            fixture.device.peer_id,
            [10, 99, 0, 3].into(),
            replacement.clone(),
            FlowKind::Tcp,
        )
        .expect("second IP");
    let available = observed
        .try_recv()
        .expect("eviction notified synchronously");
    assert!(token.is_cancelled());
    assert!(!replacement.is_cancelled());
    assert_eq!(fixture.registrations(), 1);
    drop(previous);
    assert_eq!(fixture.registrations(), 1);
    let kick = Fixture::submit(
        fixture
            .endpoint
            .reserve_edit()
            .expect("kick")
            .kick(&fixture.peer.account_id),
    );
    fixture.device.execute().await;
    assert_eq!(kick.wait(super::BOUND).await, Ok(1));
    assert!(replacement.is_cancelled());
    assert_eq!(fixture.registrations(), 0);
    drop(current);
    fixture.shutdown().await;
    assert_eq!(
        available,
        (true, true),
        "peer and policy tables at callback"
    );
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Replacement {
    Fits,
    OverLimit,
    MultipleVictims,
    Grace,
    Reject,
}

async fn check_replacement(case: Replacement) {
    let lowered = case == Replacement::OverLimit;
    let extra = case == Replacement::MultipleVictims;
    let grace = case == Replacement::Grace;
    let reject = case == Replacement::Reject;
    let limit = if lowered { 1 } else { 2 };
    let ip_limit = serde_json::json!({
        "maxIps": 2,
        "action": if reject { "reject" } else { "evictOldest" },
        "graceSecs": if grace { 60 } else { 0 }
    });
    let mut fixture = Fixture::with_policy(
        true,
        4,
        &serde_json::json!({
            "maxUserConnections": if extra { 3 } else { 2 },
            "ipLimit": ip_limit,
            "profiles":{"changed":{"maxUserConnections":limit,"ipLimit":ip_limit}}
        }),
        Arc::new(NoDns),
    );
    allow_test_sources(&mut fixture).await;
    let first = CancellationToken::new();
    let second = CancellationToken::new();
    let duplicate = CancellationToken::new();
    let mut prior_a = Some(fixture.admit(first.clone()).expect("first source"));
    let same_ip = extra.then(|| {
        fixture
            .admit(duplicate.clone())
            .expect("second on first IP")
    });
    let prior_b = fixture
        .endpoint
        .admit_inbound_peer(
            fixture.device.peer_id,
            [10, 99, 0, 3].into(),
            second.clone(),
            FlowKind::Tcp,
        )
        .expect("second source");
    apply_metadata(&mut fixture, br#"{"policy":"changed"}"#, 3).await;
    assert_eq!(fixture.registrations(), 2 + usize::from(extra));
    assert!(!first.is_cancelled() && !second.is_cancelled() && !duplicate.is_cancelled());
    if grace {
        drop(prior_a.take());
    }
    let next = CancellationToken::new();
    let arrival = fixture.endpoint.admit_inbound_peer(
        fixture.device.peer_id,
        [10, 99, 0, 4].into(),
        next.clone(),
        FlowKind::Tcp,
    );
    let error = arrival.as_ref().err().copied();
    let remaining = fixture.registrations();
    let victims = (
        first.is_cancelled(),
        duplicate.is_cancelled(),
        second.is_cancelled(),
    );
    let occupied = fixture.endpoint.streams.occupied();
    let kick = Fixture::submit(
        fixture
            .endpoint
            .reserve_edit()
            .expect("kick")
            .kick(&fixture.peer.account_id),
    );
    fixture.device.execute().await;
    let count = kick.wait(super::BOUND).await.expect("kick result");
    assert_eq!(arrival.is_ok(), next.is_cancelled());
    drop((arrival, prior_a, same_ip, prior_b));
    assert_eq!(fixture.registrations(), 0);
    assert_eq!(fixture.endpoint.streams.occupied(), 0);
    fixture.shutdown().await;
    eprintln!(
        "limit={limit} case={case:?} error={error:?} cancelled={victims:?} registered={remaining} streams={occupied} kick={count}"
    );
    let expected = match case {
        Replacement::OverLimit => Some(AdmissionFailure::Policy(
            PolicyRejectReason::MaxUserConnectionsExceeded,
        )),
        Replacement::Reject => Some(AdmissionFailure::Policy(
            PolicyRejectReason::IpLimitExceeded,
        )),
        _ => None,
    };
    assert_eq!(error, expected);
    assert_eq!(victims, (case == Replacement::Fits || extra, extra, false));
    assert_eq!(remaining, 2);
    assert_eq!(
        occupied,
        2 + u32::from(extra) + u32::from(expected.is_none()) - u32::from(grace)
    );
    assert_eq!(count, 2);
}

#[tokio::test]
async fn denied_peer_admission_cannot_evict_a_flow_after_the_account_limit_is_lowered() {
    check_replacement(Replacement::OverLimit).await;
}

#[tokio::test]
async fn valid_replacements_count_the_actual_sessions_on_the_retired_ip() {
    check_replacement(Replacement::Fits).await;
    check_replacement(Replacement::MultipleVictims).await;
}

#[tokio::test]
async fn disconnected_grace_slots_and_explicit_rejection_keep_their_existing_priority() {
    check_replacement(Replacement::Grace).await;
    check_replacement(Replacement::Reject).await;
}
