// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::*;
use std::sync::atomic::{AtomicBool, Ordering};
use std::task::{Wake, Waker};

#[derive(Default)]
struct DrainWake(AtomicBool);

impl Wake for DrainWake {
    fn wake(self: Arc<Self>) {
        self.0.store(true, Ordering::Release);
    }
}

fn subscribe(send: &mut h2::SendStream<Bytes>) -> Arc<DrainWake> {
    let signal = Arc::new(DrainWake::default());
    let waker = Waker::from(Arc::clone(&signal));
    let mut cx = Context::from_waker(&waker);
    assert!(send.poll_send_drain(&mut cx).is_pending());
    let state = send.send_state();
    assert!(state.pending_empty_end);
    assert_eq!(
        (state.queued_data_bytes, state.codec_pending_data_bytes),
        (0, 0)
    );
    signal
}

struct FaultIo {
    wire: tokio::io::DuplexStream,
    fail_flush: Arc<AtomicBool>,
}

impl AsyncRead for FaultIo {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        output: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let before = output.filled().len();
        let result = Pin::new(&mut self.wire).poll_read(cx, output);
        if let Poll::Ready(Ok(())) = result
            && output.filled().len() == before
            && output.remaining() > 0
        {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "missing close_notify",
            )));
        }
        result
    }
}

impl AsyncWrite for FaultIo {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.wire).poll_write(cx, data)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if self.fail_flush.load(Ordering::Acquire) {
            Poll::Ready(Err(io::Error::new(
                io::ErrorKind::ConnectionReset,
                "terminal flush failed",
            )))
        } else {
            Pin::new(&mut self.wire).poll_flush(cx)
        }
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.wire).poll_shutdown(cx)
    }
}

async fn completed_response(
    eof: bool,
) -> (
    h2::client::Connection<FaultIo>,
    h2::SendStream<Bytes>,
    Arc<AtomicBool>,
    tokio::io::DuplexStream,
) {
    let (client, mut wire) = tokio::io::duplex(8192);
    let fail_flush = Arc::new(AtomicBool::new(false));
    let (mut sender, mut driver) = h2::client::handshake(FaultIo {
        wire: client,
        fail_flush: Arc::clone(&fail_flush),
    })
    .await
    .expect("client handshake");
    let request = Request::post("https://test.invalid/")
        .body(())
        .expect("request");
    let (response, send) = sender.send_request(request, eof).expect("submit headers");
    let peer = async {
        let mut preface = [0; 24];
        wire.read_exact(&mut preface).await.expect("preface");
        wire.write_all(&[0, 0, 0, 4, 0, 0, 0, 0, 0])
            .await
            .expect("SETTINGS");
        while frame(&mut wire).await.0 != 1 {}
        wire.write_all(&[
            0, 0, 1, 1, 4, 0, 0, 0, 1, 0x88, 0, 0, 1, 0, 1, 0, 0, 0, 1, b'x',
        ])
        .await
        .expect("complete response");
    };
    let read = async {
        let mut body = response.await.expect("response").into_body();
        assert_eq!(
            body.data()
                .await
                .expect("response bytes")
                .expect("response data")
                .as_ref(),
            b"x"
        );
        assert!(body.data().await.is_none());
    };
    tokio::select! {
        result = &mut driver => panic!("early connection close: {result:?}"),
        () = async { tokio::join!(peer,read); } => {}
    }
    (driver, send, fail_flush, wire)
}

#[tokio::test]
async fn driver_drop_wakes_a_queued_empty_end_with_a_send_error() {
    tokio::time::timeout(Duration::from_secs(20), async {
        let (driver, mut send, _, _wire) = completed_response(false).await;
        send.send_data(Bytes::new(), true)
            .expect("queue END_STREAM");
        let signal = subscribe(&mut send);
        drop(driver);
        assert!(
            signal.0.load(Ordering::Acquire),
            "driver drop must wake drain"
        );
        let state = poll_fn(|cx| Poll::Ready(send.poll_send_drain(cx))).await;
        assert!(
            state.is_ready() && send.send_error().is_some(),
            "dropped before END_STREAM encoded, drain={state:?} error={:?}",
            send.send_error()
        );
    })
    .await
    .expect("review must converge");
}

#[tokio::test]
async fn codec_failure_wakes_an_empty_end_and_retains_the_first_cause() {
    tokio::time::timeout(Duration::from_secs(20), async {
        let (mut driver, mut send, fail, _wire) = completed_response(false).await;
        send.send_data(Bytes::new(), true)
            .expect("queue END_STREAM");
        let signal = subscribe(&mut send);
        fail.store(true, Ordering::Release);
        let error = (&mut driver).await.expect_err("flush error");
        assert!(
            signal.0.load(Ordering::Acquire),
            "codec failure must wake drain"
        );
        assert_eq!(
            error.get_io().expect("I/O error").kind(),
            io::ErrorKind::ConnectionReset
        );
        drop(driver);
        let state = poll_fn(|cx| Poll::Ready(send.poll_send_drain(cx))).await;
        assert!(state.is_ready(), "failed END_STREAM flush, drain={state:?}");
        let cause = send.send_error().expect("original flush failure");
        assert_eq!(
            cause.get_io().expect("stream I/O error").kind(),
            io::ErrorKind::ConnectionReset
        );
    })
    .await
    .expect("review must converge");
}

#[tokio::test]
async fn empty_terminal_cannot_escape_a_connection_error_or_excluding_goaway() {
    for excluded in [false, true] {
        tokio::time::timeout(Duration::from_secs(20), async {
            let (mut driver, mut send, _, mut wire) = completed_response(false).await;
            send.send_data(Bytes::new(), true)
                .expect("accept empty END_STREAM");
            let signal = subscribe(&mut send);
            if excluded {
                wire.write_all(&[0, 0, 8, 7, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0])
                    .await
                    .expect("exclude stream one");
            }
            wire.shutdown().await.expect("truncated input");
            let result = (&mut driver).await;
            if !excluded {
                assert!(result.is_err(), "truncated carrier must fail");
            }
            assert!(
                signal.0.load(Ordering::Acquire),
                "missed terminal notification"
            );
            let state = poll_fn(|cx| send.poll_send_drain(cx)).await;
            let error = send
                .send_error()
                .expect("retain connection failure for the empty frame");
            if excluded {
                assert!(state.peer_excluded_by_goaway);
                assert!(error.is_go_away() && error.is_remote(), "{error:?}");
            } else {
                assert_eq!(
                    error.get_io().expect("read error").kind(),
                    io::ErrorKind::UnexpectedEof
                );
            }
        })
        .await
        .expect("error delivery");
    }
}

#[tokio::test]
async fn a_completed_empty_end_is_not_reclassified_on_driver_drop() {
    tokio::time::timeout(Duration::from_secs(20), async {
        let (mut driver, mut send, _, _wire) = completed_response(false).await;
        send.send_data(Bytes::new(), true).expect("END_STREAM");
        let state = tokio::select! {
            result=&mut driver=>panic!("premature driver close {result:?}"),
            state=poll_fn(|cx|send.poll_send_drain(cx))=>state,
        };
        assert!(!state.has_pending_data() && !state.has_discarded_data());
        drop(driver);
        assert!(
            send.send_error().is_none(),
            "retired terminal is already flushed"
        );
    })
    .await
    .expect("empty END_STREAM drains");
}

#[tokio::test]
async fn shared_driver_keeps_its_existing_goaway_policy() {
    tokio::time::timeout(Duration::from_secs(20), async {
        let (driver, _send, _, mut wire) = completed_response(true).await;
        wire.write_all(&[0, 0, 8, 7, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0])
            .await
            .expect("GOAWAY");
        wire.shutdown().await.expect("abrupt peer close");
        driver.await.expect("default-off shared policy");
    })
    .await
    .expect("shared GOAWAY handling");
}

#[tokio::test]
async fn normal_goaway_cannot_hide_a_truncated_dedicated_transport() {
    tokio::time::timeout(Duration::from_secs(20), async {
        let (mut driver, _send, _, mut wire) = completed_response(true).await;
        driver.enable_peer_close_wait();
        driver.set_peer_goaway_wait(true);
        wire.write_all(&[0, 0, 8, 7, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0])
            .await
            .expect("GOAWAY");
        wire.shutdown().await.expect("premature transport EOF");
        let error = driver.await.expect_err("GOAWAY cannot authenticate EOF");
        assert_eq!(
            error.get_io().expect("TLS EOF").kind(),
            io::ErrorKind::UnexpectedEof
        );
    })
    .await
    .expect("review must converge");
}
