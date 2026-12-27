// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::*;
use std::task::Context;
use std::time::Duration;
use tokio::sync::Notify;

struct Observer;
impl AsyncSocksSessionObserver for Observer {
    fn observe(&self, _event: AsyncSocksSessionEvent, _at: Instant) {}
}

#[derive(Default)]
struct Frontend {
    bytes: Vec<u8>,
    flushed: Vec<usize>,
    committed: Arc<Notify>,
    fail: bool,
    hold: bool,
}

impl AsyncWrite for Frontend {
    fn poll_write(
        mut self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.bytes.extend_from_slice(bytes);
        Poll::Ready(Ok(bytes.len()))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if std::mem::take(&mut self.hold) {
            cx.waker().wake_by_ref();
            return Poll::Pending;
        }
        if self.fail {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        }
        let count = self.bytes.len();
        self.flushed.push(count);
        self.committed.notify_one();
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

struct Source {
    committed: Arc<Notify>,
    calls: usize,
}

impl NativeSocksRead for Source {
    async fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.calls += 1;
        match self.calls {
            1 | 2 => buf[0] = 1,
            3 => {
                self.committed.notified().await;
                buf[0] = 2;
            }
            4 => return Ok(0),
            _ => panic!("a pending read was restarted"),
        }
        Ok(1)
    }
}

#[tokio::test]
async fn idle_flush_does_not_poll_the_same_pending_read_twice() {
    let mut client = Frontend::default();
    let mut counters = AsyncSocksDirectionCounters::default();
    let calls = std::sync::atomic::AtomicUsize::new(0);
    let (release, mut gate) = tokio::sync::oneshot::channel();
    let read = poll_fn(|cx| {
        calls.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        Pin::new(&mut gate)
            .poll(cx)
            .map(|ready| Some(Ok(ready.expect("release input"))))
    });
    {
        let next = next_download(read, &mut client, &mut counters, &Observer, true, false, None);
        tokio::pin!(next);
        poll_fn(|cx| {
            assert!(next.as_mut().poll(cx).is_pending());
            Poll::Ready(())
        })
        .await;
        assert_eq!(calls.load(std::sync::atomic::Ordering::Relaxed), 1);
        release.send(7).expect("signal input");
        let outcome = tokio::time::timeout(Duration::from_secs(20), next)
            .await
            .expect("flush must not consume the input notification")
            .expect("flush")
            .expect("active read")
            .expect("input");
        assert_eq!(outcome, 7);
    }
    assert_eq!(client.flushed, [0]);
    assert_eq!(calls.load(std::sync::atomic::Ordering::Relaxed), 2);
}

#[tokio::test]
async fn blocked_idle_flush_cannot_lose_read_progress_or_repoll_eof() {
    for terminal in [true, false] {
        let mut client = Frontend {
            hold: true,
            ..Frontend::default()
        };
        let mut counts = AsyncSocksDirectionCounters::default();
        let calls = std::sync::atomic::AtomicUsize::new(0);
        let read = poll_fn(|_cx| {
            let old = calls.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            match (terminal, old) {
                (true, 0) => Poll::Ready(Some(Ok(0))),
                (false, 0) => Poll::Pending,
                (false, 1) => Poll::Ready(Some(Ok(7))),
                _ => panic!("read completed twice"),
            }
        });
        let result = tokio::time::timeout(
            Duration::from_secs(20),
            next_download(read, &mut client, &mut counts, &Observer, true, false, None),
        )
        .await
        .expect("flush resumes the retained read")
        .expect("flush")
        .expect("input")
        .expect("count");
        assert_eq!(result, if terminal { 0 } else { 7 });
        assert_eq!(client.flushed, [0]);
        assert_eq!(counts.pending_writes, 1);
    }
}

#[tokio::test]
async fn flush_before_waiting_and_at_eof_without_restarting_the_read() {
    for fail in [true, false] {
        let mut client = Frontend {
            fail,
            ..Frontend::default()
        };
        let mut reader = Source {
            committed: Arc::clone(&client.committed),
            calls: 0,
        };
        let mut counters = AsyncSocksDirectionCounters::default();
        let result = tokio::time::timeout(
            Duration::from_secs(20),
            relay_download_with_policy_dyn(
                &mut reader,
                &mut client,
                &mut counters,
                &Observer,
                None,
                None,
                DownlinkBudget::default(),
            ),
        )
        .await
        .expect("read requires the pending frontend flush");
        if fail {
            assert!(result.is_err());
            assert_eq!(
                counters.first_write_failure.expect("flush failure").kind,
                io::ErrorKind::BrokenPipe
            );
            assert_eq!(client.bytes, [1, 1]);
        } else {
            assert!(result.expect("download").is_some());
            assert_eq!(client.bytes, [1, 1, 2]);
            assert_eq!(client.flushed, [2, 3]);
            assert_eq!(reader.calls, 4);
        }
    }
}
