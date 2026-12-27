// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::{CancellationToken, XhttpH2LegacyApplication, XhttpStreamIo};
use crate::vless_server_policy::PlainVlessServerPolicy;
use crate::xhttp_server::application_queue;
use bytes::Bytes;
use std::time::Duration;
use tokio::io::AsyncWriteExt;

#[tokio::test]
async fn dispatch_does_not_grant_an_unparsed_post_a_success_on_shutdown() {
    let (app, control) = XhttpH2LegacyApplication::for_test(Bytes::new());
    let stop = CancellationToken::new();
    let policy = PlainVlessServerPolicy::new(1, 1, Duration::from_secs(30)).expect("policy");
    let (dispatch, mut queue) = application_queue(policy, stop.clone());
    dispatch.legacy.try_dispatch(app).expect("admitted");
    let item = queue.try_recv().expect("queued");
    let supervised = item.supervise(&stop, async |admission, token| {
        drop(admission);
        stop.cancel();
        token.cancelled().await;
        crate::raw_server_async_session::ApplicationOutcome::Failed
    });
    tokio::time::timeout(Duration::from_secs(15), supervised).await.expect("supervisor shutdown");
    assert!(control.is_cancelled());
    assert!(control.error_termination(), "an unconfirmed application cannot acknowledge an empty POST");
}

#[tokio::test]
async fn dispatch_keeps_a_handler_failure_distinct_from_a_sibling_completion() {
    use crate::raw_server_async_session::ApplicationOutcome;
    let stop = CancellationToken::new();
    let policy = PlainVlessServerPolicy::new(2, 2, Duration::from_millis(20)).expect("policy");
    let (dispatch, mut queue) = application_queue(policy, stop.clone());
    let (first, rejected) = XhttpH2LegacyApplication::for_test(Bytes::new());
    let (second, successful) = XhttpH2LegacyApplication::for_test(Bytes::new());
    dispatch.legacy.try_dispatch(first).expect("first");
    dispatch.legacy.try_dispatch(second).expect("second");
    let application = queue.try_recv().expect("admitted");
    application.supervise(&stop, async |admission, _| {
        drop(admission);
        assert!(!rejected.is_cancelled());
        ApplicationOutcome::Failed
    }).await;
    assert!(rejected.error_termination() && rejected.is_cancelled());
    assert!(!stop.is_cancelled() && !successful.is_cancelled());
    queue.try_recv().expect("sibling").supervise(&stop, async |admission, _| {
        drop(admission);
        ApplicationOutcome::Complete
    }).await;
    assert!(successful.is_cancelled() && !successful.error_termination());
}

#[tokio::test]
async fn writer_loss_cannot_publish_success_before_the_handler_has_returned() {
    for success in [false, true] {
        let (app, control) = XhttpH2LegacyApplication::for_test(Bytes::new());
        let mut stream = XhttpStreamIo::legacy(app);
        let end = stream.begin_application();
        drop(stream);
        assert!(!control.is_cancelled());
        if success {
            end.complete();
        } else {
            drop(end);
        }
        assert!(control.is_cancelled());
        assert_eq!(control.error_termination(), !success);
    }
}

#[tokio::test]
async fn an_earlier_half_close_does_not_hide_a_later_application_failure() {
    let (app, control) = XhttpH2LegacyApplication::for_test(Bytes::new());
    let mut stream = XhttpStreamIo::legacy(app);
    let end = stream.begin_application();
    stream.shutdown().await.expect("half-close");
    assert!(!control.is_cancelled());
    assert!(control.upload_boundary().ended_at().is_none());
    drop(stream);
    drop(end);
    assert!(control.is_cancelled());
    assert!(control.error_termination());
}

#[tokio::test]
async fn full_and_closed_dispatchers_reject_before_releasing_the_writer() {
    let policy = PlainVlessServerPolicy::new(1, 1, Duration::from_millis(20)).expect("policy");
    let (dispatch, queue) = application_queue(policy, CancellationToken::new());
    let (first, active) = XhttpH2LegacyApplication::for_test(Bytes::new());
    dispatch
        .legacy
        .try_dispatch(first)
        .expect("first application");
    let (excess, denied) = XhttpH2LegacyApplication::for_test(Bytes::new());
    assert!(dispatch.legacy.try_dispatch(excess).is_err());
    assert!(denied.error_termination() && denied.is_cancelled());
    assert!(!active.is_cancelled());
    drop(queue);
    assert!(active.error_termination() && active.is_cancelled(), "discarded before dispatch");
    let (late, closed) = XhttpH2LegacyApplication::for_test(Bytes::new());
    assert!(dispatch.legacy.try_dispatch(late).is_err());
    assert!(closed.error_termination() && closed.is_cancelled());
}

#[tokio::test]
async fn a_dropped_dispatch_future_cannot_accept_queued_work() {
    let policy = PlainVlessServerPolicy::new(1, 1, Duration::from_secs(30)).expect("policy");
    let (dispatch, mut queue) = application_queue(policy, CancellationToken::new());
    let (app, control) = XhttpH2LegacyApplication::for_test(Bytes::new());
    dispatch.legacy.try_dispatch(app).expect("admitted");
    let item = queue.try_recv().expect("admission");
    drop(async move { drop(item) });
    assert!(control.error_termination() && control.is_cancelled());
}

#[tokio::test]
async fn transport_stop_precedes_dropping_the_queued_application() {
    let policy = PlainVlessServerPolicy::new(1, 1, Duration::from_secs(30)).expect("policy");
    let (dispatch, queue) = application_queue(policy, CancellationToken::new());
    let (app, control) = XhttpH2LegacyApplication::for_test(Bytes::new());
    dispatch.legacy.try_dispatch(app).expect("admitted");
    control.cancel();
    assert!(control.error_termination());
    drop(queue);
}
