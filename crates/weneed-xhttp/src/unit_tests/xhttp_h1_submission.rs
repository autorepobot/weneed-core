// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::{H1ServerConnectionEnd, H1StreamShutdown};
use std::future::poll_fn;
use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::time::Instant;
use weneed_reality_server_flight::CancellationToken;

struct Gate {
    stop: Option<io::Result<()>>,
    calls: usize,
}

impl AsyncRead for Gate {
    fn poll_read(self: Pin<&mut Self>, _: &mut Context<'_>, _: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        Poll::Pending
    }
}

impl AsyncWrite for Gate {
    fn poll_write(self: Pin<&mut Self>, _: &mut Context<'_>, input: &[u8]) -> Poll<io::Result<usize>> {
        assert_eq!(input, b"0\r\n\r\n");
        Poll::Ready(Ok(input.len()))
    }

    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.calls += 1;
        self.stop.take().map_or(Poll::Pending, Poll::Ready)
    }
}

fn lifetime() -> std::time::Instant {
    (Instant::now() + Duration::from_secs(60)).into_std()
}

#[tokio::test(start_paused = true)]
async fn the_response_owner_publishes_success_only_after_the_terminal_flush() {
    use crate::xhttp_h1_server::{H1ServerResponseStream, H1ServerStreamEvent, StreamEnd};
    use crate::xhttp_h1_server::connection_io::write_server_streaming_body;

    for success in [false, true] {
        let (events, mut body) = H1ServerResponseStream::channel(2);
        events.try_send(H1ServerStreamEvent::Ready).expect("ready");
        events.try_send(H1ServerStreamEvent::Finish).expect("finish");
        let (tx, rx) = tokio::sync::oneshot::channel();
        body.set_response_end_callback(move |end| tx.send(end).expect("callback"));
        let mut writer = Gate {
            stop: Some(if success { Ok(()) } else { Err(io::ErrorKind::BrokenPipe.into()) }),
            calls: 0,
        };
        let token = CancellationToken::new();
        let mut written = 0;
        let mut submit = H1StreamShutdown::new(Duration::from_secs(1));
        let result = write_server_streaming_body(
            &mut writer, &mut body, lifetime(), &token, &mut written, true, None,
            Some(&mut submit), None,
        ).await;
        drop(body);
        let receipt = submit.into_result().expect("terminal submission");
        assert_eq!(result.is_ok(), success);
        assert_eq!(receipt.is_ok(), success);
        assert_eq!(writer.calls, 1);
        assert_eq!(written, 5);
        let expected = if success { StreamEnd::Flushed } else { StreamEnd::Interrupted };
        assert_eq!(rx.await.expect("one outcome"), expected);
    }
}

#[tokio::test(start_paused = true)]
async fn submission_never_replays_a_failed_local_shutdown() {
    let mut writer = Gate { stop: Some(Err(io::ErrorKind::ConnectionReset.into())), calls: 0 };
    let mut submit = H1StreamShutdown::new(Duration::from_millis(250));
    let token = CancellationToken::new();
    for _ in 0..2 {
        assert_eq!(submit.submit(&mut writer, lifetime(), &token).await, Err(H1ServerConnectionEnd::Io));
    }
    let result = submit.into_result().expect("submitted shutdown");
    assert_eq!(result.expect_err("preserve reset").kind(), io::ErrorKind::ConnectionReset);
    assert_eq!(writer.calls, 1);
}

#[tokio::test(start_paused = true)]
async fn dropped_or_timed_out_submission_never_reverts_to_a_fresh_writer() {
    for dropped in [true, false] {
        let mut writer = Gate { stop: None, calls: 0 };
        let mut submit = H1StreamShutdown::new(Duration::from_millis(250));
        let token = CancellationToken::new();
        {
            let mut blocked = std::pin::pin!(submit.submit(&mut writer, lifetime(), &token));
            poll_fn(|cx| {
                assert!(blocked.as_mut().poll(cx).is_pending());
                Poll::Ready(())
            }).await;
            if !dropped {
                tokio::time::advance(Duration::from_secs(1)).await;
                assert_eq!(blocked.await, Err(H1ServerConnectionEnd::Io));
            }
        }
        assert_eq!(writer.calls, 1);
        let error = submit.into_result().expect("started").expect_err("incomplete close");
        assert_eq!(error.kind(), if dropped { io::ErrorKind::Interrupted } else { io::ErrorKind::TimedOut });
    }
}

#[cfg(feature = "transport-xhttp")]
#[tokio::test(start_paused = true)]
async fn a_late_tunnel_close_has_its_own_shutdown_budget() {
    use crate::xhttp_h1_server::{H1ServerPolicy, H1ServerResponseStream, H1ServerStreamEvent};
    use crate::xhttp_h1_server::connection_io::write_server_streaming_body;

    let mut writer = Gate { stop: Some(Ok(())), calls: 0 };
    let mut submit = H1StreamShutdown::new(Duration::from_secs(2));
    let stop = CancellationToken::new();
    let mut written = 0;
    let (events, mut body) = H1ServerResponseStream::channel(2);
    events.try_send(H1ServerStreamEvent::Ready).expect("start response");
    let lifetime = H1ServerPolicy::default().with_application_lifetime().body_lifetime(lifetime());
    let transfer = write_server_streaming_body(
        &mut writer, &mut body, lifetime, &stop, &mut written, true, None, Some(&mut submit), None,
    );
    let end = async {
        tokio::time::advance(Duration::from_mins(15)).await;
        events.try_send(H1ServerStreamEvent::Finish).expect("late end");
    };
    let (result, ()) = tokio::join!(transfer, end);
    result.expect("terminal sent");
    assert_eq!(writer.calls, 1);
    assert!(submit.into_result().expect("submission").is_ok());
}

#[tokio::test(start_paused = true)]
async fn connection_deadline_remains_distinct_from_shutdown_io_timeout() {
    let mut writer = Gate { stop: None, calls: 0 };
    let mut submit = H1StreamShutdown::new(Duration::from_secs(30));
    let token = CancellationToken::new();
    let limit = Instant::now() + Duration::from_secs(5);
    let outcome = submit.submit(&mut writer, limit.into_std(), &token).await;
    assert_eq!(outcome, Err(H1ServerConnectionEnd::MaxLifetime));
    assert_eq!(submit.into_result().expect("submitted").expect_err("expired").kind(), io::ErrorKind::TimedOut);
}

#[tokio::test(start_paused = true)]
async fn streaming_shutdown_uses_the_remaining_connection_lifetime_and_observes_stop() {
    for cancelled in [true, false] {
        let mut writer = Gate { stop: Some(Ok(())), calls: 0 };
        let mut submit = H1StreamShutdown::new(Duration::from_secs(30));
        let token = CancellationToken::new();
        if cancelled {
            token.cancel();
        }
        let limit = Instant::now() + Duration::from_secs(5);
        let outcome = submit.submit(&mut writer, limit.into_std(), &token).await;
        if cancelled {
            assert_eq!(outcome, Err(H1ServerConnectionEnd::Cancelled));
            assert_eq!(writer.calls, 0);
            assert!(submit.into_result().expect("cancelled").is_err());
        } else {
            outcome.expect("end submitted");
            assert_eq!(submit.into_result().expect("started").expect("close ok"), limit);
            assert_eq!(writer.calls, 1);
        }
    }
}
