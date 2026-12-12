// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Deterministic cancellation between the relay's biased select-arm polls.
use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};

use weneed_reality_server_flight::CancellationToken;
use tokio::io::{AsyncRead, ReadBuf};

use super::record_relay_result;
use crate::raw_server_async_observe::RawServerAsyncObserver;
use crate::raw_server_async_relay::relay_ws_directions;
use crate::ws_transport::{
    WsCancelled, WsFailureOperation, WsOptions, WsRetirementErrorSource, WsRole, WsStream,
    shared_with_maintenance,
};

struct CancelDuringRead<R> {
    inner: R,
    cancellation: CancellationToken,
    prior_error: Option<io::Error>,
    triggered: bool,
}

impl<R: AsyncRead + Unpin> AsyncRead for CancelDuringRead<R> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        output: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if !this.triggered {
            this.triggered = true;
            // The relay's cancellation arm has already returned Pending. A
            // real WS poll now observes the same cancellation inside this poll.
            let prior = this.prior_error.take();
            this.cancellation.cancel();
            if let Some(error) = prior {
                return Poll::Ready(Err(error));
            }
        }
        Pin::new(&mut this.inner).poll_read(cx, output)
    }
}

async fn run_case(prior_error: Option<io::Error>, expect_cancellation: bool) {
    let original_message = prior_error.as_ref().map(ToString::to_string);
    let original_kind = prior_error.as_ref().map(io::Error::kind);
    let cancellation = CancellationToken::new();
    let (carrier, _peer) = tokio::io::duplex(64);
    let ws = WsStream::from_upgraded(
        carrier,
        WsRole::Server,
        WsOptions::default(),
        Vec::new(),
        Vec::new(),
        cancellation.clone(),
    )
    .unwrap();
    let (ws, mut maintenance) = shared_with_maintenance(ws);
    let close_budget = maintenance.close_budget();
    let (reader, mut writer) = tokio::io::split(ws);
    let mut reader = CancelDuringRead {
        inner: reader,
        cancellation: cancellation.clone(),
        prior_error,
        triggered: false,
    };
    let observer = RawServerAsyncObserver::new(1, 1);
    let result = Box::pin(relay_ws_directions(
        &mut reader,
        &mut writer,
        &mut tokio::io::empty(),
        &mut tokio::io::sink(),
        &[],
        &cancellation,
        &observer,
        &close_budget,
    ))
    .await;
    assert!(cancellation.is_cancelled());
    let error = result.as_ref().unwrap_err();
    if expect_cancellation {
        assert!(error.get_ref().unwrap().is::<WsCancelled>());
    } else {
        assert_eq!(error.kind(), original_kind.unwrap());
        assert_eq!(error.to_string(), original_message.as_deref().unwrap());
    }
    record_relay_result(result, &observer);
    let retirement = maintenance.join_retirement().await;
    assert!(retirement.snapshot.protocol_closed_at.is_none());
    let first_failure = retirement.snapshot.first_failure.as_ref().unwrap();
    assert_eq!(first_failure.operation, WsFailureOperation::Cancelled);
    assert_eq!(
        first_failure.error.source,
        WsRetirementErrorSource::Cancelled
    );
    let closure = retirement.snapshot.clone();
    observer.record_ws_retirement(retirement);
    let snapshot = observer.snapshot();
    assert_eq!(snapshot.sessions_completed, 0);
    assert_eq!(snapshot.ws_protocol_close_failures, 1);
    assert_eq!(snapshot.first_ws_closure_failure, Some(closure));
    if expect_cancellation {
        assert_eq!(snapshot.sessions_cancelled, 1);
        assert_eq!(snapshot.relay_failures, 0);
        assert!(snapshot.first_relay_failure.is_none());
    } else {
        assert_eq!(snapshot.sessions_cancelled, 0);
        assert_eq!(snapshot.relay_failures, 1);
        assert_eq!(
            snapshot.first_relay_failure.as_deref(),
            original_message.as_deref()
        );
    }
}

#[tokio::test]
async fn ws_cancel_inside_io_poll_keeps_typed_session_cancellation_and_closure() {
    Box::pin(run_case(None, true)).await;
}

#[tokio::test]
async fn ws_cancel_after_original_io_error_keeps_original_relay_failure() {
    Box::pin(run_case(
        Some(io::Error::new(
            io::ErrorKind::ConnectionReset,
            "original relay read failed before cancellation",
        )),
        false,
    ))
    .await;
}

#[tokio::test]
async fn ws_cancel_text_without_typed_marker_keeps_original_relay_failure() {
    Box::pin(run_case(
        Some(io::Error::new(
            io::ErrorKind::ConnectionAborted,
            "WS connection cancelled",
        )),
        false,
    ))
    .await;
}
