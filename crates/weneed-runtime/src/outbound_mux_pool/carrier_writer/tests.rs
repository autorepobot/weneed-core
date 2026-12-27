// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::*;
use std::future::poll_fn;
use std::sync::{Arc, Mutex};
use tokio::io::AsyncWriteExt;
use tokio::sync::oneshot;

#[derive(Default)]
struct Observed {
    data: Vec<u8>,
    finishes: usize,
    closes: usize,
    aborts: usize,
}

struct TestWriter {
    observed: Arc<Mutex<Observed>>,
    gate: Option<oneshot::Receiver<io::Result<()>>>,
    fail_finish: bool,
    deferred: bool,
    fail_close: bool,
}

impl NativeSocksWrite for TestWriter {
    fn session_id(&self) -> Option<&str> {
        None
    }

    async fn write(&mut self, input: &[u8]) -> io::Result<usize> {
        if let Some(gate) = self.gate.take() {
            gate.await.expect("write gate")?;
        }
        let n = input.len().min(2);
        self.observed
            .lock()
            .expect("data")
            .data
            .extend_from_slice(&input[..n]);
        Ok(n)
    }

    fn close_session(&mut self) -> impl Future<Output = io::Result<()>> {
        self.observed.lock().expect("close").closes += 1;
        std::future::ready(if self.fail_close {
            Err(io::ErrorKind::InvalidData.into())
        } else {
            Ok(())
        })
    }

    fn abort_session(&self) {
        self.observed.lock().expect("abort").aborts += 1;
    }
}

impl NativeStreamingWrite for TestWriter {
    type EndObservation = ();

    fn end_policy(&self) -> crate::native_socks_transport::StreamEndPolicy {
        use crate::native_socks_transport::StreamEndPolicy;
        if self.deferred {
            StreamEndPolicy::FramedResponse
        } else {
            StreamEndPolicy::Duplex
        }
    }

    fn finish_upload(&mut self) -> impl Future<Output = io::Result<()>> {
        self.observed.lock().expect("finish").finishes += 1;
        std::future::ready(if self.fail_finish {
            Err(io::ErrorKind::ConnectionReset.into())
        } else {
            Ok(())
        })
    }
}

fn gated() -> (
    CarrierWriter<TestWriter>,
    Arc<Mutex<Observed>>,
    oneshot::Sender<io::Result<()>>,
) {
    let observed = Arc::new(Mutex::new(Observed::default()));
    let (release, gate) = oneshot::channel();
    let writer = CarrierWriter::new(TestWriter {
        observed: Arc::clone(&observed),
        gate: Some(gate),
        fail_finish: false,
        deferred: false,
        fail_close: false,
    });
    (writer, observed, release)
}

#[tokio::test]
async fn a_framed_carrier_retains_the_http_owner_after_upload_shutdown() {
    for failed in [false, true] {
        let (mut writer, observed, _release) = gated();
        let inner = writer.output.idle_mut().expect("ready");
        inner.deferred = true;
        inner.fail_close = failed;
        writer.shutdown().await.expect("request submitted");
        writer.shutdown().await.expect("idempotent request end");
        assert_eq!(observed.lock().expect("progress").closes, 0);
        for _ in 0..2 {
            let result = writer.finish_response().await;
            assert_eq!(
                result.err().map(|error| error.kind()),
                failed.then_some(io::ErrorKind::InvalidData)
            );
        }
        let state = observed.lock().expect("final observation");
        assert_eq!(state.finishes, 1);
        assert_eq!(state.closes, 1);
    }
}

#[tokio::test]
async fn vectored_write_owns_only_one_payload_and_handles_short_native_writes() {
    let (mut writer, observed, release) = gated();
    let first = [
        io::IoSlice::new(b""),
        io::IoSlice::new(b"abc"),
        io::IoSlice::new(b"def"),
    ];
    poll_fn(|cx| {
        assert!(matches!(
            Pin::new(&mut writer).poll_write_vectored(cx, &first),
            Poll::Ready(Ok(6))
        ));
        assert!(
            Pin::new(&mut writer)
                .poll_write(cx, b"discard")
                .is_pending()
        );
        assert!(Pin::new(&mut writer).poll_flush(cx).is_pending());
        Poll::Ready(())
    })
    .await;
    release.send(Ok(())).expect("release");
    assert_eq!(writer.write(b"!").await.expect("shorter payload"), 1);
    writer.shutdown().await.expect("shutdown");
    writer.shutdown().await.expect("idempotent");
    assert_eq!(
        writer
            .write(b"x")
            .await
            .expect_err("no post-FIN writes")
            .kind(),
        io::ErrorKind::BrokenPipe
    );
    let result = observed.lock().expect("result");
    assert_eq!(result.data, b"abcdef!");
    assert_eq!((result.finishes, result.closes, result.aborts), (1, 1, 0));
}

#[tokio::test]
async fn cancellation_is_terminal_even_when_a_helper_retries_interrupted_io() {
    for buffered in [false, true] {
        let (mut writer, observed, release) = gated();
        if buffered {
            poll_fn(|cx| {
                assert!(matches!(
                    Pin::new(&mut writer).poll_write(cx, b"owned"),
                    Poll::Ready(Ok(5))
                ));
                Poll::Ready(())
            })
            .await;
        }
        release
            .send(Err(io::ErrorKind::Interrupted.into()))
            .expect("cancel upload");
        // Check the first and sticky errors directly. Running write_all
        // before this assertion would itself spin on a regression.
        for _ in 0..2 {
            let result = poll_fn(|cx| Pin::new(&mut writer).poll_write(cx, b"new")).await;
            assert_eq!(
                result.expect_err("cancelled writer").kind(),
                io::ErrorKind::ConnectionAborted
            );
        }
        let error = writer
            .write_all(b"final")
            .await
            .expect_err("terminal writer");
        assert_eq!(error.kind(), io::ErrorKind::ConnectionAborted);
        let state = observed.lock().expect("observations");
        assert_eq!(state.aborts, 1);
        assert_eq!(state.data, Vec::<u8>::new());
    }
}

#[tokio::test]
async fn pending_write_and_finish_failures_reach_shutdown_without_replay() {
    for fail_finish in [false, true] {
        let (mut writer, observed, release) = gated();
        writer.output.idle_mut().expect("idle writer").fail_finish = fail_finish;
        poll_fn(|cx| {
            assert!(matches!(
                Pin::new(&mut writer).poll_write(cx, b"payload"),
                Poll::Ready(Ok(7))
            ));
            assert!(Pin::new(&mut writer).poll_shutdown(cx).is_pending());
            Poll::Ready(())
        })
        .await;
        release
            .send(if fail_finish {
                Ok(())
            } else {
                Err(io::ErrorKind::ConnectionReset.into())
            })
            .expect("release");
        for _ in 0..2 {
            assert_eq!(
                writer
                    .shutdown()
                    .await
                    .expect_err("deferred failure")
                    .kind(),
                io::ErrorKind::ConnectionReset
            );
        }
        let result = observed.lock().expect("result");
        assert_eq!(result.finishes, usize::from(fail_finish));
        assert_eq!(result.closes, 0);
        assert_eq!(result.aborts, 1);
    }
}
