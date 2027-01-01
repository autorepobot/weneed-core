// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Observe the manager independently of the caller's receipt future.
use super::{Arc, Fixture};
use crate::inbound_accounts::InboundAccountError;
use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::task::{Context, Waker};
use weneed_config_adapter::parse_api_user_patch_request;

fn poll_queued<T>(mut operation: Pin<&mut impl Future<Output = T>>) {
    assert!(
        operation
            .as_mut()
            .poll(&mut Context::from_waker(Waker::noop()))
            .is_pending()
    );
}

#[tokio::test(start_paused = true)]
async fn late_patch_updates_the_table_and_publishes_one_event_after_timeout() {
    let mut fixture = Fixture::new(true, 8);
    let request = parse_api_user_patch_request(br#"{"name":"resolved"}"#).expect("valid patch");
    let generation = Arc::new(AtomicUsize::new(1));
    let state = Arc::clone(&generation);
    let edit = fixture
        .manager
        .prepare_endpoint_patch("wg-local", &fixture.peer.account_id, &request)
        .expect("valid operation");
    let mut pending = Box::pin(edit.execute(move || {
        Some(move || {
            state.fetch_add(1, Ordering::AcqRel);
            (2, true)
        })
    }));
    poll_queued(pending.as_mut());
    assert_eq!(fixture.device.queued(), 1);
    tokio::time::advance(super::super::management::RECEIPT_TIMEOUT).await;
    assert_eq!(pending.await, Err(InboundAccountError::DeviceTimedOut));
    assert_eq!(fixture.current_name().as_ref(), "original");
    assert_eq!(generation.load(Ordering::Acquire), 1);
    assert_eq!(fixture.events.current_seq(), 0);
    assert!(matches!(
        fixture
            .manager
            .prepare_endpoint_delete("wg-local", &fixture.peer.account_id),
        Err(InboundAccountError::DeviceBusy)
    ));
    fixture.device.execute().await;
    assert_eq!(fixture.current_name().as_ref(), "resolved");
    assert_eq!(
        fixture.device.installed().await[0].name.as_ref(),
        "resolved"
    );
    assert_eq!(generation.load(Ordering::Acquire), 2);
    assert_eq!(fixture.events.current_seq(), 1);
    fixture.shutdown().await;
}

#[tokio::test]
async fn device_rejection_does_not_commit_a_version_or_event() {
    let mut fixture = Fixture::new(false, 8);
    let edit = fixture
        .manager
        .prepare_endpoint_delete("wg-local", &fixture.peer.account_id)
        .expect("known peer in the management snapshot");
    let generation = Arc::new(AtomicUsize::new(1));
    let state = Arc::clone(&generation);
    let mut pending = Box::pin(edit.execute(move || {
        Some(move || {
            state.fetch_add(1, Ordering::AcqRel);
            (2, true)
        })
    }));
    poll_queued(pending.as_mut());
    fixture.device.execute().await;
    assert!(matches!(
        pending.await,
        Err(InboundAccountError::DeviceRejected(_))
    ));
    assert_eq!(fixture.endpoint.total_peer_count(), 1);
    assert_eq!(generation.load(Ordering::Acquire), 1);
    assert_eq!(fixture.events.current_seq(), 0);
    fixture.shutdown().await;
}

#[tokio::test]
async fn kick_rechecks_the_owner_and_remains_a_single_device_operation() {
    let mut fixture = Fixture::new(true, 8);
    let cancel = super::CancellationToken::new();
    let session = fixture.admit(cancel.clone()).expect("admitted flow");
    let revoked = super::CancellationToken::new();
    let prior_listener = revoked.clone();
    let kick = fixture
        .manager
        .prepare_endpoint_kick("wg-local", &fixture.peer.account_id)
        .expect("valid kick");
    let mut pending =
        Box::pin(kick.execute(move || (!prior_listener.is_cancelled()).then_some(|| (1, false))));
    poll_queued(pending.as_mut());
    revoked.cancel();
    fixture.device.execute().await;
    assert_eq!(pending.await, Err(InboundAccountError::PeerOwnerChanged));
    assert!(!cancel.is_cancelled());
    assert_eq!(fixture.events.current_seq(), 0);

    let kick = fixture
        .manager
        .prepare_endpoint_kick("wg-local", &fixture.peer.account_id)
        .expect("replacement listener");
    let mut pending = Box::pin(kick.execute(|| Some(|| (1, false))));
    poll_queued(pending.as_mut());
    assert!(!cancel.is_cancelled());
    fixture.device.execute().await;
    assert_eq!(
        pending.await,
        Ok((1, false, ("wireguard", fixture.peer.account_id.clone(), 1)))
    );
    assert!(cancel.is_cancelled());
    assert_eq!(fixture.device.queued(), 0);
    assert_eq!(fixture.events.current_seq(), 1);
    drop(session);
    fixture.shutdown().await;
}

#[tokio::test]
async fn reservation_precedes_acceptance_and_a_closed_queue_cannot_publish() {
    for expected in [
        InboundAccountError::DeviceBusy,
        InboundAccountError::DeviceUnavailable,
    ] {
        let mut fixture = Fixture::new(true, 1);
        if expected == InboundAccountError::DeviceBusy {
            fixture.device.fill();
        } else {
            fixture.device.close();
        }
        let queued = fixture.device.queued();
        let edit = fixture
            .manager
            .prepare_endpoint_kick("wg-local", &fixture.peer.account_id)
            .expect("prepare the existing peer");
        let admitted = AtomicUsize::new(0);
        let result = edit
            .execute_with(
                || Some(|| (1, false)),
                || {
                    admitted.fetch_add(1, Ordering::SeqCst);
                    |_| ()
                },
            )
            .await;
        assert_eq!(result, Err(expected));
        assert_eq!(admitted.load(Ordering::SeqCst), 0);
        assert_eq!(fixture.device.queued(), queued);
        for _ in 0..queued {
            fixture.device.execute().await;
        }
        assert_eq!(fixture.events.current_seq(), 0);
        fixture.shutdown().await;
    }
}

#[tokio::test(start_paused = true)]
async fn late_success_and_refusal_are_delivered_to_the_management_owner() {
    for installed in [false, true] {
        let mut fixture = Fixture::new(installed, 4);
        let edit = fixture
            .manager
            .prepare_endpoint_delete("wg-local", &fixture.peer.account_id)
            .expect("initial table includes the peer");
        let (result, mut received) = tokio::sync::oneshot::channel();
        let mut waiting = Box::pin(edit.execute_with(
            || Some(|| (2, true)),
            || move |reply| result.send(reply).expect("the owner is still alive"),
        ));
        poll_queued(waiting.as_mut());
        assert_eq!(fixture.device.queued(), 1);
        tokio::time::advance(super::super::management::RECEIPT_TIMEOUT).await;
        assert_eq!(waiting.await, Err(InboundAccountError::DeviceTimedOut));
        assert!(matches!(
            received.try_recv(),
            Err(tokio::sync::oneshot::error::TryRecvError::Empty)
        ));
        fixture.device.execute().await;
        let replied = received.await.expect("device reached a final decision");
        if installed {
            let (version, dirty, deleted) = replied.expect("delete executed");
            assert_eq!((version, dirty, deleted.kicked_sessions), (2, true, 0));
            assert_eq!(fixture.events.current_seq(), 1);
        } else {
            assert!(matches!(
                replied,
                Err(InboundAccountError::DeviceRejected(_))
            ));
            assert_eq!(fixture.events.current_seq(), 0);
        }
        fixture.shutdown().await;
    }
}

#[tokio::test]
async fn a_dropped_client_cannot_remove_the_device_completion_handler() {
    let mut fixture = Fixture::new(true, 4);
    let edit = fixture
        .manager
        .prepare_endpoint_kick("wg-local", &fixture.peer.account_id)
        .expect("existing peer");
    let (sender, receiver) = tokio::sync::oneshot::channel();
    let mut operation = Box::pin(edit.execute_with(
        || Some(|| (1, false)),
        || move |outcome| sender.send(outcome).expect("receipt owner remains"),
    ));
    poll_queued(operation.as_mut());
    drop(operation);
    assert_eq!(fixture.events.current_seq(), 0);
    fixture.device.execute().await;
    assert_eq!(
        receiver.await.expect("device response"),
        Ok((1, false, ("wireguard", fixture.peer.account_id.clone(), 0)))
    );
    assert_eq!(fixture.events.current_seq(), 1);
    fixture.shutdown().await;
}
