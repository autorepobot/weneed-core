// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::*;
use std::task::Context;
use std::time::Duration;
use tokio::io::ReadBuf;

struct Fragments {
    position: usize,
    end: usize,
    fragment: usize,
}

impl AsyncRead for Fragments {
    fn poll_read(
        mut self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        output: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let count = (self.end - self.position)
            .min(self.fragment)
            .min(output.remaining());
        for _ in 0..count {
            output.put_slice(&[u8::try_from(self.position % 251).expect("test sequence")]);
            self.position += 1;
        }
        Poll::Ready(Ok(()))
    }
}

#[derive(Default)]
struct Sink {
    limit: Option<usize>,
    accepted: Vec<u8>,
    batches: Vec<usize>,
    flushed: Vec<usize>,
}

impl Sink {
    fn accept(&mut self, input: &[u8]) {
        self.batches.push(input.len());
        self.accepted.extend_from_slice(input);
    }

    fn check_bytes(&self, length: usize) {
        assert_eq!(self.accepted.len(), length);
        for (index, &byte) in self.accepted.iter().enumerate() {
            assert_eq!(usize::from(byte), index % 251, "index {index}");
        }
    }
}

impl NativeSocksWrite for Sink {
    fn session_id(&self) -> Option<&str> {
        None
    }

    fn preferred_write_chunk(&self) -> Option<usize> {
        self.limit
    }

    fn write<'a>(
        &'a mut self,
        input: &'a [u8],
    ) -> impl Future<Output = io::Result<usize>> + Send + 'a {
        self.accept(input);
        std::future::ready(Ok(input.len()))
    }

    fn close_session(&mut self) -> impl Future<Output = io::Result<()>> + Send + '_ {
        std::future::ready(Ok(()))
    }

    fn abort_session(&self) {}
}

impl AsyncWrite for Sink {
    fn poll_write(
        mut self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        input: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.accept(input);
        Poll::Ready(Ok(input.len()))
    }

    fn poll_flush(mut self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let end = self.accepted.len();
        self.flushed.push(end);
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

#[tokio::test]
async fn upload_groups_ready_reads_under_the_writer_budget() {
    for framed in [false, true] {
        let mut source = Fragments {
            position: 0,
            end: 16_800,
            fragment: 1_400,
        };
        let mut writer = Sink {
            limit: framed.then_some(16_375),
            ..Sink::default()
        };
        let mut counts = AsyncSocksDirectionCounters::default();
        let stop = CancellationToken::new();
        let mut pipeline = 0;
        let end = tokio::time::timeout(
            Duration::from_secs(20),
            relay_upload_with_policy_and_monitor(
                &mut source,
                &mut writer,
                &[],
                &mut counts,
                &mut pipeline,
                UploadRelayControl {
                    observer: &(),
                    stop_reads: Some(&stop),
                    policy: UploadStopPolicy::StopAdmissions,
                    monitor: None,
                },
            ),
        )
        .await
        .expect("upload completion")
        .expect("upload");
        assert!(matches!(end, UploadReadEnd::FrontendEof));
        writer.check_bytes(source.end);
        assert_eq!(counts.read_bytes, 16_800);
        assert_eq!(counts.committed_bytes, 16_800);
        if framed {
            assert_eq!(writer.batches, [16_375, 425]);
            assert_eq!(counts.buffered_bytes_peak, 16_375);
        } else {
            assert_eq!(writer.batches, [1_400; 12]);
        }
    }
}

#[tokio::test]
async fn server_groups_ready_reads_and_flushes_each_committed_batch() {
    let mut source = Fragments {
        position: 0,
        end: 16_800,
        fragment: 1_400,
    };
    let mut writer = Sink::default();
    let observer = crate::raw_server_async_observe::RawServerAsyncObserver::new(1, 1);
    crate::raw_server_async_relay::relay_downlink_aligned(
        &mut source,
        &mut writer,
        &observer,
        Some(16_375),
    )
    .await
    .expect("downlink");
    writer.check_bytes(source.end);
    assert_eq!(writer.batches, [16_375, 425]);
    assert_eq!(writer.flushed, [16_375, 16_800]);
}

struct FullReads {
    lengths: Vec<usize>,
}

#[test]
fn packet_reply_wait_preserves_the_download_policy_in_both_directions() {
    let fallback = Duration::from_secs(
        weneed_config_adapter::NativePolicyValues::default().downlink_only_secs,
    );
    assert_eq!(PostDrain::new(None).limit, fallback);
    for downlink_only in [None, Some(Duration::from_secs(2)), Some(Duration::from_secs(15))] {
        let limits = crate::connection_policy::EffectiveStreamTimeouts {
            conn_idle: None,
            uplink_only: Some(Duration::from_secs(3)),
            downlink_only,
            udp_idle: None,
            buffer_bytes: 16_384,
            live_counters: None,
        };
        let policy = Arc::new(AsyncPolicyMonitor::new(None, Some(limits)));
        assert_eq!(PostDrain::new(Some(&policy)).limit, downlink_only.unwrap_or(fallback));
    }
}

#[tokio::test(start_paused = true)]
async fn packet_upload_idle_only_bounds_a_pending_read_after_the_posts_are_done() {
    let end = PostDrain::new(None);
    let before = end.idle();
    tokio::pin!(before);
    poll_fn(|cx| {
        assert!(before.as_mut().poll(cx).is_pending());
        Poll::Ready(())
    }).await;
    tokio::time::advance(Duration::from_secs(30)).await;
    poll_fn(|cx| {
        assert!(before.as_mut().poll(cx).is_pending());
        Poll::Ready(())
    }).await;
    end.start();
    let remaining = end.limit;
    for _ in 0..3 {
        let pending = end.idle();
        tokio::pin!(pending);
        poll_fn(|cx| {
            assert!(pending.as_mut().poll(cx).is_pending());
            Poll::Ready(())
        }).await;
        tokio::time::advance(remaining / 2).await;
        poll_fn(|cx| {
            assert!(pending.as_mut().poll(cx).is_pending(), "progress must retain the GET");
            Poll::Ready(())
        }).await;
    }
    tokio::time::timeout(remaining * 2, end.idle()).await.expect("idle window did not close");
}

impl NativeSocksRead for FullReads {
    fn read<'a>(
        &'a mut self,
        dst: &'a mut [u8],
    ) -> impl Future<Output = io::Result<usize>> + Send + 'a {
        self.lengths.push(dst.len());
        if self.lengths.len() == 3 {
            return std::future::ready(Ok(0));
        }
        dst.fill(0x6a);
        std::future::ready(Ok(dst.len()))
    }
}

#[tokio::test]
async fn opening_budget_is_debited_once_for_any_upstream_reader() {
    let mut source = FullReads {
        lengths: Vec::new(),
    };
    let mut writer = Sink::default();
    let mut counters = AsyncSocksDirectionCounters::default();
    let eof = relay_download_with_policy_dyn(
        &mut source,
        &mut writer,
        &mut counters,
        &(),
        None,
        None,
        DownlinkBudget::prefixed(16_310, 16_348),
    )
    .await
    .expect("download");
    assert!(eof.is_some());
    assert_eq!(source.lengths, [16_310, 16_348, 16_348]);
    assert_eq!(writer.batches, [16_310, 16_348]);
    assert_eq!(counters.partial_reads, 0);
    assert_eq!(counters.committed_bytes, 32_658);
    assert_eq!(writer.flushed, [32_658]);
}

#[tokio::test(start_paused = true)]
async fn blocked_output_keeps_exactly_one_batch_and_rechecks_ready_input() {
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

    let (mut sender, mut source) = tokio::io::duplex(9_000);
    let (mut target, mut receiver) = tokio::io::duplex(32);
    let observer = crate::raw_server_async_observe::RawServerAsyncObserver::new(1, 1);
    // The write side cannot accept an entire 1,400-byte prefix yet.
    let first = vec![0x21; 1_400];
    sender.write_all(&first).await.expect("first input");
    let relay = crate::raw_server_async_relay::relay_downlink_aligned(
        &mut source,
        &mut target,
        &observer,
        Some(16_384),
    );
    tokio::pin!(relay);
    poll_fn(|cx| {
        assert!(relay.as_mut().poll(cx).is_pending());
        Poll::Ready(())
    })
    .await;
    let mut accepted = [0; 32];
    receiver
        .read_exact(&mut accepted)
        .await
        .expect("prompt prefix");
    assert_eq!(accepted, [0x21; 32]);
    let second = vec![0x32; 9_000];
    sender
        .write_all(&second)
        .await
        .expect("fill the entire input pipe");
    poll_fn(|cx| {
        assert!(relay.as_mut().poll(cx).is_pending());
        assert!(Pin::new(&mut sender).poll_write(cx, b"x").is_pending());
        Poll::Ready(())
    })
    .await;
    sender.shutdown().await.expect("input EOF");
    let mut suffix = vec![0; first.len() - accepted.len() + second.len()];
    let (result, drained) = tokio::time::timeout(Duration::from_secs(20), async {
        tokio::join!(&mut relay, receiver.read_exact(&mut suffix))
    })
    .await
    .expect("writer wake resumes both batches");
    result.expect("downlink");
    drained.expect("complete output");
    assert_eq!(
        [accepted.to_vec(), suffix].concat(),
        [first, second].concat()
    );
}

#[tokio::test]
async fn an_account_bucket_only_blocks_batching_in_the_limited_direction() {
    use crate::connection_policy::PolicyRateLimiter;
    use weneed_config_adapter::NativeRateLimitPlan;
    let limiter = Arc::new(PolicyRateLimiter::new(NativeRateLimitPlan::default()));
    let mut policy = AsyncPolicyMonitor::new(None, None);
    policy.rate_limiter = Some(Arc::clone(&limiter));
    let policy = Arc::new(policy);
    for (upload, download) in [(0, 0), (0, 1_000_000), (1_000_000, 0), (0, 0)] {
        limiter.update(NativeRateLimitPlan {
            upload_bytes_per_sec: upload,
            download_bytes_per_sec: download,
            ..NativeRateLimitPlan::default()
        });
        let mut client = Fragments {
            position: 0,
            end: 4_200,
            fragment: 1_400,
        };
        let mut writer = Sink {
            limit: Some(16_375),
            ..Sink::default()
        };
        let mut counts = AsyncSocksDirectionCounters::default();
        let stop = CancellationToken::new();
        let mut pipeline = 0;
        let end = tokio::time::timeout(
            Duration::from_secs(20),
            relay_upload_with_policy_and_monitor(
                &mut client,
                &mut writer,
                &[],
                &mut counts,
                &mut pipeline,
                UploadRelayControl {
                    observer: &(),
                    stop_reads: Some(&stop),
                    policy: UploadStopPolicy::StopAdmissions,
                    monitor: Some(&policy),
                },
            ),
        )
        .await
        .expect("bounded upload")
        .expect("relay");
        assert!(matches!(end, UploadReadEnd::FrontendEof));
        assert_eq!(counts.committed_bytes, 4_200);
        writer.check_bytes(client.end);
        if upload == 0 {
            assert_eq!(writer.batches, [4_200]);
        } else {
            assert_eq!(writer.batches, [1_400; 3]);
        }
    }
}

struct StopAfterPrefix {
    stop: CancellationToken,
    calls: usize,
}

impl AsyncRead for StopAfterPrefix {
    fn poll_read(
        mut self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        dst: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        self.calls += 1;
        dst.put_slice(b"held");
        self.stop.cancel();
        Poll::Ready(Ok(()))
    }
}

#[tokio::test]
async fn a_rate_bucket_cannot_discard_a_prefix_already_owned_by_the_uploader() {
    use crate::connection_policy::PolicyRateLimiter;
    use weneed_config_adapter::NativeRateLimitPlan;

    for rate in [0, 1_000_000] {
        let mut monitor = AsyncPolicyMonitor::new(None, None);
        monitor.rate_limiter = Some(Arc::new(PolicyRateLimiter::new(NativeRateLimitPlan {
            upload_bytes_per_sec: rate,
            ..NativeRateLimitPlan::default()
        })));
        let monitor = Arc::new(monitor);
        for policy in [UploadStopPolicy::StopAdmissions, UploadStopPolicy::DrainOwned] {
            let stop = CancellationToken::new();
            let mut source = StopAfterPrefix { stop: stop.clone(), calls: 0 };
            let mut writer = Sink {
                limit: Some(16_375),
                ..Sink::default()
            };
            let mut counts = AsyncSocksDirectionCounters::default();
            let mut pipeline = 0;
            let end = tokio::time::timeout(
                Duration::from_secs(20),
                relay_upload_with_policy_and_monitor(
                    &mut source,
                    &mut writer,
                    &[],
                    &mut counts,
                    &mut pipeline,
                    UploadRelayControl {
                        observer: &(),
                        stop_reads: Some(&stop),
                        policy,
                        monitor: Some(&monitor),
                    },
                ),
            )
            .await
            .expect("upload must stop")
            .expect("stop after the first read");
            assert!(matches!(end, UploadReadEnd::Stopped));
            assert_eq!((source.calls, counts.read_bytes), (1, 4));
            let expected: &[u8] = if policy == UploadStopPolicy::DrainOwned {
                b"held"
            } else {
                b""
            };
            assert_eq!(writer.accepted, expected, "upload rate {rate}");
            assert_eq!(counts.committed_bytes, expected.len() as u64);
        }
    }
}

#[tokio::test]
async fn an_upload_stop_fences_every_additional_poll_of_a_ready_batch() {
    for policy in [
        UploadStopPolicy::StopAdmissions,
        UploadStopPolicy::DrainOwned,
    ] {
        let stop = CancellationToken::new();
        let mut source = StopAfterPrefix {
            stop: stop.clone(),
            calls: 0,
        };
        let mut writer = Sink {
            limit: Some(16_375),
            ..Sink::default()
        };
        let mut counters = AsyncSocksDirectionCounters::default();
        let mut pipeline = 0;
        let end = relay_upload_with_policy_and_monitor(
            &mut source,
            &mut writer,
            &[],
            &mut counters,
            &mut pipeline,
            UploadRelayControl {
                observer: &(),
                stop_reads: Some(&stop),
                policy,
                monitor: None,
            },
        )
        .await
        .expect("upload stop");
        assert!(matches!(end, UploadReadEnd::Stopped));
        assert_eq!(source.calls, 1);
        assert_eq!(counters.read_bytes, 4);
        let expected: &[u8] = if policy == UploadStopPolicy::DrainOwned {
            b"held"
        } else {
            b""
        };
        assert_eq!(writer.accepted, expected);
        assert_eq!(counters.committed_bytes, expected.len() as u64);
    }
}
