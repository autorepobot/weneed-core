// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::UploadBoundary;
use std::future::poll_fn;
use std::task::Poll;
use std::time::Duration;
use tokio::time::timeout;

#[tokio::test]
async fn a_split_post_waits_for_the_verdict_even_if_the_get_is_already_done() {
    for accepted in [true, false] {
        for withdrawn in [true, false] {
            let marker = UploadBoundary::default();
            let stop = super::CancellationToken::new();
            marker.track_application();
            marker.consumed(3);
            marker.record_request_end(3);
            marker.release_download();
            if withdrawn {
                marker.withdraw_download();
            }
            marker.finish();
            let confirm = marker.confirm_post(3, &stop);
            tokio::pin!(confirm);
            poll_fn(|cx| {
                assert!(confirm.as_mut().poll(cx).is_pending());
                Poll::Ready(())
            }).await;
            if accepted {
                marker.complete_application();
            } else {
                marker.reject_response();
            }
            assert_eq!(confirm.await, accepted);
        }
    }
}

#[tokio::test(start_paused = true)]
async fn losing_the_owner_can_never_acknowledge_an_unconfirmed_post() {
    for delivery in ["queued", "expired", "cancelled", "missing-end", "partial"] {
        let marker = UploadBoundary::default();
        let stop = super::CancellationToken::new();
        marker.enqueue_application();
        if delivery != "queued" {
            marker.track_application();
        }
        marker.consumed(if delivery == "partial" { 2 } else { 3 });
        if delivery != "missing-end" {
            marker.record_request_end(3);
        }
        marker.withdraw_download();
        if matches!(delivery, "partial" | "missing-end") {
            marker.complete_application();
        }
        if delivery == "cancelled" {
            stop.cancel();
        }
        let verdict = timeout(Duration::from_secs(25), marker.confirm_post(3, &stop))
            .await
            .expect("verdict wait must be bounded");
        assert!(!verdict, "{delivery}");
    }
}

#[test]
fn a_withdrawn_download_requires_a_receipt_even_before_dispatch() {
    let boundary = UploadBoundary::default();
    boundary.record_request_end(4);
    boundary.withdraw_download();
    assert!(boundary.unconfirmed_after_withdrawal(4));
    boundary.consumed(4);
    assert!(!boundary.unconfirmed_after_withdrawal(4));
}

#[test]
fn withdrawal_needs_both_wire_end_and_full_consumer_progress() {
    for (seen, count, acceptable) in [(false, 3, false), (true, 2, false), (true, 3, true)] {
        let boundary = UploadBoundary::default();
        boundary.track_application();
        boundary.consumed(count);
        if seen {
            boundary.record_request_end(3);
        }
        boundary.withdraw_download();
        assert_eq!(boundary.unconfirmed_after_withdrawal(3), !acceptable);
    }
}

#[tokio::test]
async fn explicit_half_close_does_not_require_a_request_end() {
    let marker = UploadBoundary::default();
    marker.track_application();
    let _request = marker.duplex_request(std::future::pending::<Result<u64, ()>>());
    marker.release_download();
    timeout(Duration::from_secs(10), marker.before_download_end())
        .await
        .expect("explicit half-close while upload is live");
    assert!(!marker.response_failed());
    assert!(marker.ended_at().is_none());
}

#[tokio::test]
async fn application_failure_releases_an_abandoned_writer_as_failed() {
    let marker = UploadBoundary::default();
    marker.track_application();
    marker.finish();
    let finish = marker.before_download_end();
    tokio::pin!(finish);
    poll_fn(|cx| {
        assert!(finish.as_mut().poll(cx).is_pending());
        Poll::Ready(())
    })
    .await;
    marker.reject_response();
    timeout(Duration::from_secs(10), finish)
        .await
        .expect("handler exit");
    assert!(marker.response_failed());
}

#[tokio::test]
async fn framed_request_checks_surplus_in_both_completion_orders() {
    for queued_first in [false, true] {
        for count in [3, 4] {
            let marker = UploadBoundary::default();
            marker.track_application();
            let request = marker.duplex_request(async { Ok::<_, ()>(count) });
            tokio::pin!(request);
            if queued_first {
                request.as_mut().await.expect("request body");
            }
            marker.consumed(3);
            marker.protocol_finished();
            marker.release_download();
            let finish = marker.before_download_end();
            tokio::pin!(finish);
            if !queued_first {
                poll_fn(|cx| {
                    assert!(finish.as_mut().poll(cx).is_pending());
                    Poll::Ready(())
                })
                .await;
                request.await.expect("request body");
            }
            timeout(Duration::from_secs(10), finish)
                .await
                .expect("request validated");
            assert_eq!(marker.response_failed(), count != 3);
        }
    }
}

#[tokio::test]
async fn a_failed_body_releases_both_waiters_and_cannot_be_reclassified() {
    let marker = UploadBoundary::default();
    marker.track_application();
    marker.protocol_finished();
    assert!(marker.duplex_request(async { Err(()) }).await.is_err());
    timeout(Duration::from_secs(10), marker.before_download_end())
        .await
        .expect("bad body releases writer");
    marker.release_download();
    assert!(marker.response_failed());
}
