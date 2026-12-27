// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::*;
use std::time::Duration;

fn immediate() -> XhttpSessionRegistry {
    XhttpSessionRegistry::spawn_with_application_policy(
        CancellationToken::new(),
        XhttpSessionRegistryPolicy::default().with_reject_buffer_overflow_immediately(true),
        XhttpH2ApplicationPolicy::default(),
    )
    .expect("native immediate admission")
}

#[tokio::test]
async fn immediate_h1_admission_respects_the_original_deadline_and_stop() {
    use crate::xhttp_h1_packet_backpressure::{
        H1PacketAdmissionContext, H1PacketAdmissionLifetime, H1PacketBackpressureObserver,
    };
    for elapsed in [true, false] {
        let registry = immediate();
        let forced = CancellationToken::new();
        let mut deadline = std::time::Instant::now();
        if !elapsed {
            deadline += Duration::from_secs(60);
            forced.cancel();
        }
        let lifetime = H1PacketAdmissionLifetime { deadline, forced };
        let context = H1PacketAdmissionContext {
            lifetime: &lifetime,
            observation: &H1PacketBackpressureObserver::default(),
        };
        let result = registry.admit_packet_up_h1("cancelled", 0, vec![1], context, None).await;
        assert!(result.is_err(), "revoked H1 request admitted: {result:?}");
        assert_eq!(registry.session_count(), 0);
        assert_eq!(registry.admit_packet_up("cancelled", 0, vec![2]).await.expect("replacement"), PacketUpAccept::New);
        registry.close_all();
    }
}

#[tokio::test]
async fn immediate_h2_admission_does_not_publish_bytes_after_revocation() {
    use crate::xhttp_h2_packet_backpressure::{
        H2PacketAdmissionContext, H2PacketAdmissionLifetime, H2PacketBackpressureObserver,
    };
    for source in 0..3 {
        let registry = immediate();
        let _binding = registry.claim_legacy_application("paired").expect("paired GET");
        let stop = CancellationToken::new();
        let connection = CancellationToken::new();
        let lifetime = H2PacketAdmissionLifetime::new(stop.clone(), Some(connection.clone()));
        match source {
            0 => stop.cancel(),
            1 => connection.cancel(),
            _ => lifetime.finish(),
        }
        let context = H2PacketAdmissionContext {
            lifetime: &lifetime,
            observation: &H2PacketBackpressureObserver::default(),
        };
        let result = registry.admit_packet_up_h2("paired", 0, vec![1], context, None).await;
        assert!(result.is_err(), "revoked H2 request admitted: {result:?}");
        assert_eq!(registry.session_count(), 1);
        assert_eq!(registry.admit_packet_up("paired", 0, vec![2]).await.expect("replacement"), PacketUpAccept::New);
        registry.close_all();
    }
}

#[cfg(feature = "transport-xhttp-h3")]
#[tokio::test]
async fn a_stopped_h3_request_cannot_create_a_pending_session() {
    use crate::xhttp_h2_packet_backpressure::PacketAdmissionWaitContext;
    let stop = CancellationToken::new();
    let registry = immediate();
    stop.cancel();
    let result = registry
        .admit_for_response(
            "unused",
            0,
            vec![1],
            Some(PacketAdmissionWaitContext::H3(&stop)),
            None,
        )
        .await;
    assert!(matches!(result, Err(XhttpSessionRegistryError::ApplicationClosed)));
    assert_eq!(registry.session_count(), 0);
    registry.close_all();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn concurrent_reentry_after_owner_exit_never_acquires_a_slot() {
    let registry = XhttpSessionRegistry::spawn(CancellationToken::new()).expect("registry");
    for sequence in 0..32 {
        let id = format!("closed-{sequence}");
        let binding = registry.claim_legacy_application(&id).expect("claim");
        registry
            .admit_packet_up(&id, 0, vec![1])
            .await
            .expect("pair");
        let ready = Arc::new(tokio::sync::Barrier::new(3));
        let mut calls = tokio::task::JoinSet::new();
        for posting in [true, false] {
            let gate = Arc::clone(&ready);
            let id = id.clone();
            let registry = registry.clone();
            calls.spawn(async move {
                gate.wait().await;
                if posting {
                    matches!(
                        registry.admit_packet_up(&id, 1, vec![2]).await,
                        Err(XhttpSessionRegistryError::ApplicationClosed)
                    )
                } else {
                    matches!(
                        registry.claim_legacy_application(&id),
                        Err(XhttpSessionRegistryError::ApplicationClosed)
                    )
                }
            });
        }
        binding.control.cancel();
        tokio::time::timeout(Duration::from_secs(15), async {
            ready.wait().await;
            while let Some(result) = calls.join_next().await {
                assert!(
                    result.expect("admission task"),
                    "closed identity was admitted: {id}"
                );
            }
        })
        .await
        .expect("admission did not settle");
        assert_eq!(registry.session_count(), 0);
        assert_eq!(registry.inner.lock_registry().pending_sessions, 0);
    }
}

#[cfg(feature = "transport-xhttp")]
#[tokio::test]
async fn protocol_terminal_blocks_later_posts_while_the_download_is_alive() {
    let registry = XhttpSessionRegistry::spawn(CancellationToken::new()).expect("registry");
    let binding = registry.claim_legacy_application("open").expect("download");
    registry
        .admit_packet_up("open", 0, vec![1])
        .await
        .expect("first packet");
    binding.control.upload_boundary().finish();
    assert!(matches!(
        registry.admit_packet_up("open", 1, vec![2]).await,
        Err(XhttpSessionRegistryError::ApplicationClosed)
    ));
    assert!(!binding.control.is_cancelled());
    assert_eq!(registry.session_count(), 1);
    binding.lease.cancel();
}

#[tokio::test]
async fn finishing_the_download_keeps_one_application_until_the_owner_exits() {
    let registry = XhttpSessionRegistry::spawn(CancellationToken::new()).expect("registry");
    let mut binding = registry.claim_legacy_application("paired").expect("pair");
    registry
        .admit_packet_up("paired", 0, vec![1])
        .await
        .expect("first packet");
    binding.lease.finish_download();
    binding.lease.finish_download();
    assert!(!binding.control.is_cancelled());
    assert_eq!(registry.session_count(), 1);
    assert!(matches!(
        registry.claim_legacy_application("paired"),
        Err(XhttpSessionRegistryError::ApplicationConflict)
    ));
    registry
        .admit_packet_up("paired", 1, vec![2])
        .await
        .expect("late upload");
    let mut bytes = [0; 2];
    binding.upload.read_exact(&mut bytes).expect("late data");
    assert_eq!(bytes, [1, 2]);
    binding.lease.cancel();
    binding.lease.cancel();
    assert!(binding.control.is_cancelled());
    assert_eq!(registry.session_count(), 0);
    assert_eq!(registry.inner.lock_registry().pending_sessions, 0);
}

#[cfg(feature = "transport-xhttp")]
#[tokio::test]
async fn packet_receipt_counts_only_new_bytes_and_detects_queued_surplus() {
    for extra in [None, Some(1), Some(3)] {
        let registry = XhttpSessionRegistry::spawn(CancellationToken::new()).expect("registry");
        let mut binding = registry.claim_legacy_application("u").expect("download");
        registry.admit_packet_up("u", 0, b"end".to_vec()).await.expect("first packet");
        registry.admit_packet_up("u", 0, b"end".to_vec()).await.expect("duplicate");
        if let Some(seq) = extra {
            registry.admit_packet_up("u", seq, vec![7]).await.expect("pre-admitted bytes");
        }
        let mut buf = [0; 3];
        assert_eq!(binding.upload.read_async(&mut buf, true).await.expect("read"), 3);
        assert_eq!(&buf, b"end");
        let boundary = binding.control.upload_boundary();
        boundary.consumed(buf.len());
        boundary.protocol_finished();
        assert_eq!(binding.control.error_termination(), extra.is_some());
        assert!(registry.admit_packet_up("u", 8, vec![1]).await.is_err());
        binding.lease.cancel();
    }
}

#[cfg(feature = "transport-xhttp")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn admission_racing_the_protocol_end_is_either_counted_or_rejected() {
    let registry = XhttpSessionRegistry::spawn(CancellationToken::new()).expect("registry");
    for n in 0..32 {
        let session = format!("request-{n}");
        let mut app = registry.claim_legacy_application(&session).expect("GET");
        registry.admit_packet_up(&session, 0, vec![1]).await.expect("first");
        assert_eq!(app.upload.read_async(&mut [0], true).await.expect("read"), 1);
        let marker = app.control.upload_boundary();
        marker.consumed(1);
        let ready = Arc::new(tokio::sync::Barrier::new(2));
        let gate = Arc::clone(&ready);
        let other = registry.clone();
        let post = tokio::spawn(async move {
            gate.wait().await;
            other.admit_packet_up(&session, 1, vec![2]).await
        });
        let admitted = tokio::time::timeout(Duration::from_secs(15), async {
            ready.wait().await;
            marker.protocol_finished();
            post.await.expect("second POST")
        }).await.expect("POST and terminal did not settle");
        match admitted {
            Ok(_) => assert!(marker.has_trailing_data() && app.control.error_termination()),
            Err(error) => {
                assert!(matches!(error, XhttpSessionRegistryError::ApplicationClosed));
                assert!(!marker.has_trailing_data());
            }
        }
        app.lease.cancel();
    }
}

#[tokio::test]
async fn closing_the_listener_does_not_require_a_client_terminal() {
    let registry = XhttpSessionRegistry::spawn(CancellationToken::new()).expect("registry");
    let binding = registry.claim_legacy_application("listener").expect("pair");
    registry
        .admit_packet_up("listener", 0, vec![1])
        .await
        .expect("first packet");
    binding.lease.finish_download();
    registry.close_all();
    assert!(binding.control.is_cancelled());
    assert_eq!(registry.session_count(), 0);
    assert_eq!(registry.inner.lock_registry().pending_sessions, 0);
    assert!(matches!(
        registry.claim_legacy_application("replacement"),
        Err(XhttpSessionRegistryError::ApplicationClosed)
    ));
}

#[tokio::test]
async fn retired_get_and_post_cannot_install_a_new_session() {
    for id in ["late-post", "duplicate-get"] {
        let registry = XhttpSessionRegistry::spawn(CancellationToken::new()).expect("registry");
        let binding = registry.claim_legacy_application(id).expect("download");
        registry
            .admit_packet_up(id, 0, vec![1])
            .await
            .expect("upload");
        binding.lease.cancel();
        assert_eq!(registry.session_count(), 0);
        if id == "late-post" {
            let result = registry.admit_packet_up(id, 1, vec![2]).await;
            assert!(
                matches!(result, Err(XhttpSessionRegistryError::ApplicationClosed)),
                "late POST reopened a slot"
            );
        } else {
            assert!(
                matches!(
                    registry.claim_legacy_application(id),
                    Err(XhttpSessionRegistryError::ApplicationClosed)
                ),
                "late GET reopened a slot"
            );
        }
        assert_eq!(registry.session_count(), 0);
    }
}

#[tokio::test]
async fn cancellation_racing_reentry_cannot_republish_the_session() {
    let registry = XhttpSessionRegistry::spawn(CancellationToken::new()).expect("registry");
    let binding = registry.claim_legacy_application("request").expect("pair");
    registry
        .admit_packet_up("request", 0, vec![1])
        .await
        .expect("initial payload");
    binding.control.cancel();
    assert!(matches!(
        registry.claim_legacy_application("request"),
        Err(XhttpSessionRegistryError::ApplicationClosed)
    ));
    assert_eq!(registry.session_count(), 0);
}

#[tokio::test]
async fn pending_post_can_precede_get_and_pair_with_an_out_of_order_sequence() {
    let registry = XhttpSessionRegistry::spawn(CancellationToken::new()).expect("registry");
    registry
        .admit_packet_up("fresh", 1, vec![2])
        .await
        .expect("later packet");
    let mut binding = registry
        .claim_legacy_application("fresh")
        .expect("valid first GET");
    registry
        .admit_packet_up("fresh", 0, vec![1])
        .await
        .expect("fill gap");
    let mut data = [0; 2];
    binding.upload.read_exact(&mut data).expect("ordered bytes");
    assert_eq!(data, [1, 2]);
    assert!(matches!(
        registry.claim_legacy_application("fresh"),
        Err(XhttpSessionRegistryError::ApplicationConflict)
    ));
    binding.control.cancel();
    tokio::time::timeout(Duration::from_secs(15), async {
        while registry.session_count() != 0 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("cancelled application remained registered");
    assert_eq!(registry.inner.lock_registry().pending_sessions, 0);
}
