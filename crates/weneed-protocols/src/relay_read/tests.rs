// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::*;
use std::collections::VecDeque;

enum Step {
    Bytes(usize),
    Pending,
    Eof,
    Fail(io::Error),
}

struct Source(VecDeque<Step>);

impl AsyncRead for Source {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        dst: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        assert_eq!(dst.filled(), &[] as &[u8]);
        match self
            .0
            .pop_front()
            .expect("no reads past the scripted boundary")
        {
            Step::Pending => {
                cx.waker().wake_by_ref();
                Poll::Pending
            }
            Step::Bytes(n) => {
                assert!(n <= dst.remaining());
                dst.put_slice(&vec![0x64; n]);
                Poll::Ready(Ok(()))
            }
            Step::Eof => Poll::Ready(Ok(())),
            Step::Fail(error) => Poll::Ready(Err(error)),
        }
    }
}

#[tokio::test]
async fn data_precedes_an_exact_one_shot_error_or_eof() {
    for failure in [false, true] {
        let stop = if failure {
            Step::Fail(io::Error::new(
                io::ErrorKind::ConnectionAborted,
                crate::vless_raw_state::NetworkPathLeaseInvalidated,
            ))
        } else {
            Step::Eof
        };
        let mut source = Source(VecDeque::from([Step::Bytes(2), stop]));
        let mut reads = RelayRead::default();
        reads.align(Some(16_384));
        let mut output = [0; 32];
        assert_eq!(
            reads.read(&mut source, &mut output).await.expect("prefix"),
            2
        );
        assert_eq!(output[..2], [0x64; 2]);
        assert!(source.0.is_empty());
        reads.align(None);
        assert_eq!(reads.read(&mut source, &mut []).await.expect("empty"), 0);
        let next = reads.read(&mut source, &mut output).await;
        if failure {
            let error = next.expect_err("original cancellation");
            assert_eq!(error.kind(), io::ErrorKind::ConnectionAborted);
            assert!(error.get_ref().is_some_and(|e| {
                e.is::<crate::vless_raw_state::NetworkPathLeaseInvalidated>()
            }));
        } else {
            assert_eq!(next.expect("deferred EOF"), 0);
        }
    }
}

#[tokio::test]
async fn a_pending_tail_returns_the_prefix_in_the_same_poll() {
    let mut source = Source(VecDeque::from([
        Step::Pending,
        Step::Bytes(1),
        Step::Pending,
        Step::Bytes(3),
        Step::Eof,
    ]));
    let mut reads = RelayRead::default();
    reads.align(Some(16_384));
    let mut output = [0; 32];
    poll_fn(|cx| {
        assert!(
            reads
                .poll_read(&mut source, &mut output, cx, || false)
                .is_pending()
        );
        assert!(matches!(
            reads.poll_read(&mut source, &mut output, cx, || false),
            Poll::Ready(Ok(1))
        ));
        Poll::Ready(())
    })
    .await;
    assert_eq!(source.0.len(), 2);
    assert_eq!(
        reads
            .read(&mut source, &mut output)
            .await
            .expect("next batch"),
        3
    );
    assert_eq!(reads.read(&mut source, &mut output).await.expect("EOF"), 0);
}

#[tokio::test]
async fn large_user_buffers_keep_full_frames_and_the_last_partial_one() {
    for (width, first, rest) in [
        (None, 3, 0),
        (Some(0), 3, 0),
        (Some(8), 16, 0),
        (Some(8), 17, 7),
        (Some(32), 22, 2),
        (Some(usize::MAX), 1, 23),
    ] {
        let mut source = Source(VecDeque::from([Step::Bytes(first)]));
        if rest != 0 {
            source.0.push_back(Step::Bytes(rest));
        }
        let mut reads = RelayRead::default();
        reads.align(width);
        let mut buf = [0; 24];
        assert_eq!(
            reads
                .read(&mut source, &mut buf)
                .await
                .expect("bounded read"),
            first + rest
        );
        assert!(source.0.is_empty());
    }
}

#[tokio::test]
async fn one_byte_source_cannot_monopolize_a_relay_poll() {
    let mut source = Source((0..=MAX_READS).map(|_| Step::Bytes(1)).collect());
    let mut reads = RelayRead::default();
    reads.align(Some(16_384));
    let mut output = [0; MAX_READS + 1];
    assert_eq!(
        reads
            .read(&mut source, &mut output)
            .await
            .expect("fair read"),
        MAX_READS
    );
    assert_eq!(source.0.len(), 1);
}

#[tokio::test]
async fn the_same_application_reader_observes_live_directional_limit_changes() {
    use weneed_config_adapter::NativeRateLimitPlan;
    let limiter = Arc::new(PolicyRateLimiter::new(NativeRateLimitPlan::default()));
    let mut reads = RelayRead::default();
    reads.align(Some(4_096));
    reads.set_pacing(SocksRelayDirection::Downlink, Some(&limiter));
    for (upload, download) in [(0, 0), (0, 1), (1, 0), (1, 1), (0, 0)] {
        limiter.update(NativeRateLimitPlan {
            upload_bytes_per_sec: upload,
            download_bytes_per_sec: download,
            ..NativeRateLimitPlan::default()
        });
        let mut source = Source(VecDeque::from([
            Step::Bytes(10),
            Step::Bytes(10),
            Step::Pending,
        ]));
        let mut output = [0; 32];
        let count = reads
            .read(&mut source, &mut output)
            .await
            .expect("ready input");
        assert_eq!(count, if download == 0 { 20 } else { 10 });
        assert_eq!(source.0.len(), if download == 0 { 0 } else { 2 });
    }
}
