// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::*;
use crate::connection_policy::EffectiveStreamTimeouts;
use crate::native_socks_transport::{PacketEnd, StreamEndPolicy};
use std::future::poll_fn;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::task::{Context, Poll};
use tokio::io::AsyncWrite;

fn monitored(upload_first: bool) -> Arc<AsyncPolicyMonitor> {
    let mut monitor = AsyncPolicyMonitor::new(
        None,
        Some(EffectiveStreamTimeouts {
            conn_idle: None,
            uplink_only: (!upload_first).then_some(Duration::from_secs(2)),
            downlink_only: upload_first.then_some(Duration::from_secs(2)),
            udp_idle: None,
            buffer_bytes: ASYNC_SOCKS_RELAY_BUFFER_BYTES,
            live_counters: None,
        }),
    );
    monitor.started_at -= Duration::from_secs(10);
    Arc::new(monitor)
}

fn expire(monitor: &AsyncPolicyMonitor) {
    // Advance only recorded deadlines, never synthesize a missing EOF.
    for clock in [&monitor.uplink_eof_ns, &monitor.downlink_eof_ns] {
        if clock.load(Ordering::Acquire) != AsyncPolicyMonitor::EOF_NONE {
            clock.store(0, Ordering::Release);
        }
    }
    monitor.last_activity_ns.store(0, Ordering::Release);
    monitor.notify.notify_waiters();
}

#[derive(Default)]
struct SuffixObserver {
    reading: AtomicBool,
    checked: AtomicBool,
}

impl AsyncSocksSessionObserver for SuffixObserver {
    fn observe(&self, event: AsyncSocksSessionEvent, _: Instant) {
        match event {
            AsyncSocksSessionEvent::RelaySocketReadPendingStarted => {
                self.reading.store(true, Ordering::Release);
            }
            AsyncSocksSessionEvent::RelaySocketReadPendingFinished => {
                self.reading.store(false, Ordering::Release);
            }
            _ => {}
        }
    }
    fn pending_request_end_budget(&self) -> Option<Duration> {
        let pending = self.reading.load(Ordering::Acquire);
        self.checked.store(pending, Ordering::Release);
        pending.then_some(Duration::from_secs(1))
    }
}

#[tokio::test(start_paused = true)]
async fn suffix_permission_is_sampled_before_dropping_the_pending_upload() {
    for extra in [false, true] {
        let policy = monitored(false);
        let observer = SuffixObserver::default();
        let fixture = Arc::new(Fixture::default());
        let mut target = TestReader {
            fixture: fixture.clone(),
            mode: ReadMode::Immediate,
            body_returned: true,
        };
        let mut writer = TestWriter(fixture.clone());
        let (mut app, mut input) = tokio::io::duplex(8);
        let mut output = tokio::io::sink();
        let cancel = CancellationToken::new();
        let mut report = TestReport::default();
        let relay = relay_streaming_directions_with_policy_dyn(
            &mut input,
            &mut output,
            &mut target,
            &mut writer,
            &[],
            SocksRelayContext {
                admitted_at: Instant::now(),
                cancellation: &cancel,
                observer: &observer,
                policy: Some(&policy),
            },
            &mut report,
        );
        tokio::pin!(relay);
        poll_fn(|cx| {
            assert!(relay.as_mut().poll(cx).is_pending());
            Poll::Ready(())
        })
        .await;
        assert!(observer.reading.load(Ordering::Acquire));
        expire(&policy);
        if extra {
            app.write_all(b"x").await.expect("extra payload after idle");
        }
        app.shutdown().await.expect("suffix after idle");
        let outcome = tokio::time::timeout(Duration::from_secs(30), &mut relay)
            .await
            .expect("bounded suffix");
        assert!(
            observer.checked.load(Ordering::Acquire),
            "pending read was dropped too early"
        );
        assert!(!observer.reading.load(Ordering::Acquire));
        if extra {
            assert!(matches!(
                outcome,
                Err(SocksSessionError::RelayIo {
                    kind: io::ErrorKind::InvalidData,
                    ..
                })
            ));
        } else {
            assert_eq!(outcome, Ok(TestEnd::StreamingClosed));
        }
        let record = fixture.data.lock().expect("events");
        assert_eq!(record.upload_ends, usize::from(!extra));
        assert_eq!(record.uploaded, [] as [u8; 0]);
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Block {
    Write,
    Flush,
    Shutdown,
    Nothing,
}

struct Frontend {
    block: Block,
    stalled: bool,
}

impl AsyncWrite for Frontend {
    fn poll_write(
        mut self: Pin<&mut Self>,
        _: &mut Context<'_>,
        input: &[u8],
    ) -> Poll<io::Result<usize>> {
        if self.block == Block::Write {
            self.stalled = true;
            return Poll::Pending;
        }
        Poll::Ready(Ok(input.len()))
    }
    fn poll_flush(mut self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        if self.block == Block::Flush {
            self.stalled = true;
            return Poll::Pending;
        }
        Poll::Ready(Ok(()))
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        if self.block == Block::Shutdown {
            self.stalled = true;
            return Poll::Pending;
        }
        Poll::Ready(Ok(()))
    }
}

struct Reply(Block, bool);
impl NativeSocksRead for Reply {
    async fn read(&mut self, output: &mut [u8]) -> io::Result<usize> {
        if !self.1 && self.0 != Block::Nothing {
            self.1 = true;
            output[0] = 42;
            return Ok(1);
        }
        if self.0 == Block::Shutdown {
            return Ok(0);
        }
        std::future::pending().await
    }
}

#[tokio::test(start_paused = true)]
async fn packet_get_idle_can_expire_cleanly_but_frontend_stalls_remain_bounded() {
    for block in [Block::Write, Block::Flush, Block::Shutdown, Block::Nothing] {
        let policy = monitored(true);
        let mut input = tokio::io::empty();
        let mut output = Frontend {
            block,
            stalled: false,
        };
        let mut target = Reply(block, false);
        let mut upload = TestWriter(Arc::new(Fixture {
            end_policy: StreamEndPolicy::Packets {
                idle_after_response: Duration::from_secs(5),
                end: PacketEnd::NoMarker,
            },
            ..Fixture::default()
        }));
        let cancel = CancellationToken::new();
        let mut report = TestReport::default();
        let result = {
            let relay = relay_streaming_directions_with_policy_dyn(
                &mut input,
                &mut output,
                &mut target,
                &mut upload,
                &[],
                SocksRelayContext {
                    admitted_at: Instant::now(),
                    cancellation: &cancel,
                    observer: &(),
                    policy: Some(&policy),
                },
                &mut report,
            );
            tokio::pin!(relay);
            poll_fn(|cx| {
                assert!(relay.as_mut().poll(cx).is_pending());
                Poll::Ready(())
            })
            .await;
            expire(&policy);
            tokio::time::advance(Duration::from_secs(3)).await;
            tokio::time::timeout(Duration::from_secs(30), &mut relay).await
        };
        assert_eq!(output.stalled, block != Block::Nothing, "{block:?}");
        let expected = if block == Block::Nothing {
            TestEnd::StreamingClosed
        } else {
            TestEnd::Cancelled
        };
        assert_eq!(result, Ok(Ok(expected)), "{block:?}");
        assert_eq!(report.cancellation_observed, block != Block::Nothing);
    }
}
