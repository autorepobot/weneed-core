// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Deterministic transfer-layer controls. Genuine TLS fallback/socket identity
//! and same-runtime recovery are qualified by the handshake child fixture.
#![allow(clippy::large_futures, reason = "These tests exercise the actual fixed 16KiB direction buffers, already bounded and accounted by the session owner; no extra heap boxes are needed")]
use super::*;
use std::future::Future;
use std::sync::Mutex;
use std::time::Duration;
use weneed_reality_server_flight::CancellationToken;
use crate::reality_server_async_buffer::RealityHandshakeBufferState;

const WAIT: Duration = Duration::from_secs(1);
const PREFIX: &[u8] = b"\x16\x03\x03\x00\x09\x02\x00\x00";

#[derive(Clone, Copy)]
enum WriteAfterThree { Continue, PendingOnce, PendingForever, Error, Zero }

#[derive(Default)]
struct WriteState { accepted: Vec<u8>, pending_seen: usize, flushes: usize, shutdowns: usize }

struct Endpoint {
    input: &'static [u8],
    wait_at_eof: bool,
    read_error: Option<io::ErrorKind>,
    write: WriteAfterThree,
    resumed: bool,
    state: Arc<Mutex<WriteState>>,
}

impl Endpoint {
    fn new(input: &'static [u8], wait_at_eof: bool, write: WriteAfterThree) -> Self {
        Self { input, wait_at_eof, read_error: None, write, resumed: false,
            state: Arc::new(Mutex::new(WriteState::default())) }
    }
}

impl AsyncRead for Endpoint {
    fn poll_read(mut self: Pin<&mut Self>, _context: &mut Context<'_>, output: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        if self.input.is_empty() {
            if let Some(kind) = self.read_error { return Poll::Ready(Err(kind.into())); }
            if self.wait_at_eof { return Poll::Pending; }
            return Poll::Ready(Ok(()));
        }
        let take = self.input.len().min(output.remaining());
        output.put_slice(&self.input[..take]);
        self.input = &self.input[take..];
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for Endpoint {
    fn poll_write(mut self: Pin<&mut Self>, context: &mut Context<'_>, input: &[u8]) -> Poll<io::Result<usize>> {
        let accepted = self.state.lock().unwrap().accepted.len();
        if accepted >= 3 {
            match self.write {
                WriteAfterThree::PendingOnce if !self.resumed => {
                    self.resumed = true;
                    self.state.lock().unwrap().pending_seen += 1;
                    context.waker().wake_by_ref();
                    return Poll::Pending;
                }
                WriteAfterThree::PendingForever => {
                    self.state.lock().unwrap().pending_seen += 1;
                    return Poll::Pending;
                }
                WriteAfterThree::Error => return Poll::Ready(Err(io::Error::new(io::ErrorKind::BrokenPipe, "fallback injected after accepted bytes"))),
                WriteAfterThree::Zero => return Poll::Ready(Ok(0)),
                WriteAfterThree::Continue | WriteAfterThree::PendingOnce => {}
            }
        }
        let take = input.len().min(if accepted < 3 { 3 - accepted } else { 2 });
        self.state.lock().unwrap().accepted.extend_from_slice(&input[..take]);
        Poll::Ready(Ok(take))
    }
    fn poll_flush(self: Pin<&mut Self>, _context: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.state.lock().unwrap().flushes += 1;
        Poll::Ready(Ok(()))
    }
    fn poll_shutdown(self: Pin<&mut Self>, _context: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.state.lock().unwrap().shutdowns += 1;
        Poll::Ready(Ok(()))
    }
}

async fn poll_pending<F: Future + Unpin>(future: &mut F) {
    std::future::poll_fn(|context| {
        assert!(Pin::new(&mut *future).poll(context).is_pending(), "control did not reach the actual pending write");
        Poll::Ready(())
    }).await;
}

async fn healthy_transfer(observer: &RealityServerAsyncObserver) {
    let client = Endpoint::new(b"upload", false, WriteAfterThree::PendingOnce);
    let target = Endpoint::new(b"live", false, WriteAfterThree::Continue);
    let downlink = Arc::clone(&client.state);
    let uplink = Arc::clone(&target.state);
    let prefix = std::io::Cursor::new(b"prefix".to_vec());
    assert_eq!(tokio::time::timeout(WAIT, relay_fallback_io(client, target, prefix,
        CancellationToken::new(), observer)).await.unwrap().unwrap(), AuthenticatedRelayTermination::EndOfStream);
    assert_eq!(downlink.lock().unwrap().accepted, b"prefixlive");
    assert_eq!(uplink.lock().unwrap().accepted, b"upload");
    assert_eq!(downlink.lock().unwrap().shutdowns, 1);
    assert_eq!(uplink.lock().unwrap().shutdowns, 1);
}

#[tokio::test]
async fn partial_pending_resumes_without_replay_and_counts_only_accepted() {
    let observer = RealityServerAsyncObserver::default();
    let mut reader = &b"payload"[..];
    let mut writer = Endpoint::new(b"", false, WriteAfterThree::PendingOnce);
    let state = Arc::clone(&writer.state);
    let mut transfer = Box::pin(copy_fallback_direction(&mut reader, &mut writer, &observer, true));
    poll_pending(&mut transfer).await;
    assert_eq!(state.lock().unwrap().accepted, b"pay");
    assert_eq!(observer.snapshot().fallback_downlink_accepted_bytes, 3);
    tokio::time::timeout(WAIT, transfer).await.unwrap().unwrap();
    assert_eq!(state.lock().unwrap().accepted, b"payload");
    assert_eq!(state.lock().unwrap().pending_seen, 1);
    assert_eq!(state.lock().unwrap().shutdowns, 1);
    assert_eq!(observer.snapshot().fallback_downlink_accepted_bytes, 7);
}

#[tokio::test]
async fn partial_hard_write_error_and_write_zero_preserve_count_then_recover() {
    for (mode, expected) in [(WriteAfterThree::Error, io::ErrorKind::BrokenPipe),
        (WriteAfterThree::Zero, io::ErrorKind::WriteZero)] {
        let observer = RealityServerAsyncObserver::default();
        let mut reader = &b"payload"[..];
        let mut writer = Endpoint::new(b"", false, mode);
        let state = Arc::clone(&writer.state);
        let error = tokio::time::timeout(WAIT, copy_fallback_direction(&mut reader, &mut writer, &observer, true)).await.unwrap().unwrap_err();
        assert_eq!(error.kind(), expected);
        assert_eq!(state.lock().unwrap().accepted, b"pay");
        assert_eq!(state.lock().unwrap().shutdowns, 0);
        assert_eq!(observer.snapshot().fallback_downlink_accepted_bytes, 3);
        healthy_transfer(&observer).await;
        assert_eq!(observer.snapshot().fallback_downlink_accepted_bytes, 13);
        assert_eq!(observer.snapshot().fallback_uplink_accepted_bytes, 6);
    }
}

#[tokio::test]
async fn partial_hard_read_error_preserves_uploaded_count_then_recovers() {
    let observer = RealityServerAsyncObserver::default();
    let mut reader = Endpoint::new(b"payload", false, WriteAfterThree::Continue);
    reader.read_error = Some(io::ErrorKind::ConnectionReset);
    let mut writer = Endpoint::new(b"", false, WriteAfterThree::Continue);
    let state = Arc::clone(&writer.state);
    let error = tokio::time::timeout(WAIT, copy_fallback_direction(&mut reader, &mut writer, &observer, false)).await.unwrap().unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::ConnectionReset);
    assert_eq!(state.lock().unwrap().accepted, b"payload");
    assert_eq!(state.lock().unwrap().shutdowns, 0);
    assert_eq!(observer.snapshot().fallback_uplink_accepted_bytes, 7);
    healthy_transfer(&observer).await;
    assert_eq!(observer.snapshot().fallback_uplink_accepted_bytes, 13);
}

#[tokio::test]
async fn retained_prefix_then_live_with_partial_pending_is_exact_once() {
    let observer = RealityServerAsyncObserver::default();
    let buffers = RealityHandshakeBufferState::new();
    let prefix = RealityAsyncFallbackPrefix::retained_prefix_for_test(PREFIX, &buffers);
    let client = Endpoint::new(b"upload", false, WriteAfterThree::PendingOnce);
    let target = Endpoint::new(b"live", false, WriteAfterThree::Continue);
    let state = Arc::clone(&client.state);
    assert_eq!(buffers.snapshot().target_replay_bytes, PREFIX.len());
    assert_eq!(tokio::time::timeout(WAIT, relay_fallback_io(client, target, AsyncReplayPrefix(prefix),
        CancellationToken::new(), &observer)).await.unwrap().unwrap(), AuthenticatedRelayTermination::EndOfStream);
    assert_eq!(state.lock().unwrap().accepted, [PREFIX, b"live"].concat());
    assert_eq!(observer.snapshot().fallback_downlink_accepted_bytes, u64::try_from(PREFIX.len() + 4).unwrap());
    assert_eq!(observer.snapshot().fallback_uplink_accepted_bytes, 6);
    assert_eq!(buffers.snapshot().target_replay_bytes, 0);
    assert_eq!(buffers.snapshot().target_replay_peak, PREFIX.len());
}

#[tokio::test]
async fn cancelled_partial_prefix_copy_drops_pending_owner_and_recovers() {
    let observer = RealityServerAsyncObserver::default();
    let buffers = RealityHandshakeBufferState::new();
    let prefix = RealityAsyncFallbackPrefix::retained_prefix_for_test(PREFIX, &buffers);
    let client = Endpoint::new(b"", true, WriteAfterThree::PendingForever);
    let target = Endpoint::new(b"live", true, WriteAfterThree::Continue);
    let state = Arc::clone(&client.state);
    let cancellation = CancellationToken::new();
    let mut transfer = Box::pin(relay_fallback_io(client, target, AsyncReplayPrefix(prefix), cancellation.clone(), &observer));
    poll_pending(&mut transfer).await;
    assert_eq!(state.lock().unwrap().accepted, &PREFIX[..3]);
    assert_eq!(observer.snapshot().fallback_downlink_accepted_bytes, 3);
    cancellation.cancel();
    assert_eq!(tokio::time::timeout(WAIT, transfer).await.unwrap().unwrap(), AuthenticatedRelayTermination::Cancelled);
    assert_eq!(state.lock().unwrap().accepted, &PREFIX[..3]);
    assert_eq!(state.lock().unwrap().shutdowns, 0);
    assert_eq!(buffers.snapshot().target_replay_bytes, 0);
    healthy_transfer(&observer).await;
    assert_eq!(observer.snapshot().fallback_downlink_accepted_bytes, 13);
}

#[tokio::test]
async fn client_clean_fin_against_silent_dest_releases_within_drain_timeout() {
    let observer = RealityServerAsyncObserver::default();
    let client = Endpoint::new(b"hello", false, WriteAfterThree::Continue);
    let downlink = Arc::clone(&client.state);
    // Half-open-tolerant silent dest: never sends EOF on target -> client.
    let target = Endpoint::new(b"", true, WriteAfterThree::Continue);
    let uplink = Arc::clone(&target.state);
    let started = Instant::now();
    let result = tokio::time::timeout(
        Duration::from_secs(2),
        relay_fallback_io_with_limits_and_drain_timeout(
            client,
            target,
            std::io::Cursor::new(Vec::<u8>::new()),
            CancellationToken::new(),
            &observer,
            RealityServerFallbackLimits::default(),
            Duration::from_millis(80),
        ),
    )
    .await
    .expect("relay must finish promptly after post-client-EOF drain timeout")
    .expect("post-client-EOF drain timeout should terminate cleanly");
    assert_eq!(result, AuthenticatedRelayTermination::EndOfStream);
    assert_eq!(uplink.lock().expect("lock uplink").accepted, b"hello");
    assert_eq!(uplink.lock().expect("lock uplink").shutdowns, 1);
    assert_eq!(
        downlink.lock().expect("lock downlink").shutdowns,
        1,
        "post-client-EOF drain timeout must issue graceful TCP shutdown toward client"
    );
    assert!(
        started.elapsed() < Duration::from_secs(1),
        "silent dest must be released promptly after drain timeout, elapsed={:?}",
        started.elapsed()
    );
}

#[tokio::test]
async fn client_clean_fin_against_responsive_dest_delivers_delayed_tail() {
    struct DelayedTarget {
        read_waker: Arc<Mutex<Option<std::task::Waker>>>,
        delay_done: Option<Pin<Box<tokio::time::Sleep>>>,
        reply: &'static [u8],
        state: Arc<Mutex<WriteState>>,
    }

    impl AsyncRead for DelayedTarget {
        fn poll_read(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            output: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            if self.state.lock().expect("lock target").shutdowns == 0 {
                // Persist the reader waker so `poll_shutdown` genuinely wakes this task once
                // client -> target forwards TCP FIN.
                *self.read_waker.lock().expect("lock read waker") = Some(cx.waker().clone());
                if self.state.lock().expect("lock target").shutdowns == 0 {
                    return Poll::Pending;
                }
            }
            let sleep = self
                .delay_done
                .get_or_insert_with(|| Box::pin(tokio::time::sleep(Duration::from_millis(60))));
            if sleep.as_mut().poll(cx).is_pending() {
                return Poll::Pending;
            }
            if self.reply.is_empty() {
                return Poll::Ready(Ok(()));
            }
            let take = self.reply.len().min(output.remaining());
            output.put_slice(&self.reply[..take]);
            self.reply = &self.reply[take..];
            Poll::Ready(Ok(()))
        }
    }

    impl AsyncWrite for DelayedTarget {
        fn poll_write(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            input: &[u8],
        ) -> Poll<io::Result<usize>> {
            self.state
                .lock()
                .expect("lock target")
                .accepted
                .extend_from_slice(input);
            Poll::Ready(Ok(input.len()))
        }

        fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            self.state.lock().expect("lock target").flushes += 1;
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            self.state.lock().expect("lock target").shutdowns += 1;
            if let Some(waker) = self.read_waker.lock().expect("lock read waker").take() {
                waker.wake();
            }
            Poll::Ready(Ok(()))
        }
    }

    let observer = RealityServerAsyncObserver::default();
    let client = Endpoint::new(b"req", false, WriteAfterThree::Continue);
    let downlink = Arc::clone(&client.state);
    let target = DelayedTarget {
        read_waker: Arc::new(Mutex::new(None)),
        delay_done: None,
        reply: b"delayed-tail-after-client-fin",
        state: Arc::new(Mutex::new(WriteState::default())),
    };
    let result = tokio::time::timeout(
        Duration::from_secs(2),
        relay_fallback_io_with_limits_and_drain_timeout(
            client,
            target,
            std::io::Cursor::new(Vec::<u8>::new()),
            CancellationToken::new(),
            &observer,
            RealityServerFallbackLimits::default(),
            Duration::from_secs(1),
        ),
    )
    .await
    .expect("responsive target must finish well within drain timeout")
    .expect("responsive target relay must succeed");
    assert_eq!(result, AuthenticatedRelayTermination::EndOfStream);
    assert_eq!(
        downlink.lock().expect("lock downlink").accepted,
        b"delayed-tail-after-client-fin"
    );
    assert_eq!(downlink.lock().expect("lock downlink").shutdowns, 1);
}

#[tokio::test]
async fn cancellation_interrupts_post_client_eof_drain_immediately() {
    let observer = RealityServerAsyncObserver::default();
    let client = Endpoint::new(b"hi", false, WriteAfterThree::Continue);
    let target = Endpoint::new(b"", true, WriteAfterThree::Continue);
    let cancellation = CancellationToken::new();
    let started = Instant::now();
    let mut transfer = Box::pin(relay_fallback_io_with_limits_and_drain_timeout(
        client,
        target,
        std::io::Cursor::new(Vec::<u8>::new()),
        cancellation.clone(),
        &observer,
        RealityServerFallbackLimits::default(),
        Duration::from_secs(30),
    ));
    poll_pending(&mut transfer).await;
    cancellation.cancel();
    let result = tokio::time::timeout(Duration::from_secs(1), transfer)
        .await
        .expect("cancellation must interrupt post-client-EOF drain promptly")
        .expect("cancellation returns Ok(Cancelled)");
    assert_eq!(result, AuthenticatedRelayTermination::Cancelled);
    assert!(
        started.elapsed() < Duration::from_secs(1),
        "cancellation took unexpectedly long: {:?}",
        started.elapsed()
    );
}

#[tokio::test]
async fn silent_bidirectional_fallback_closes_after_idle_timeout() {
    let observer = RealityServerAsyncObserver::default();
    let client = Endpoint::new(b"", true, WriteAfterThree::Continue);
    let client_state = Arc::clone(&client.state);
    let target = Endpoint::new(b"", true, WriteAfterThree::Continue);
    let target_state = Arc::clone(&target.state);
    let started = Instant::now();
    let result = tokio::time::timeout(
        Duration::from_secs(2),
        relay_fallback_io_with_limits_and_timeouts(
            client,
            target,
            std::io::Cursor::new(Vec::<u8>::new()),
            CancellationToken::new(),
            &observer,
            RealityServerFallbackLimits::default(),
            Duration::from_secs(3),
            Duration::from_millis(120),
        ),
    )
    .await
    .expect("bidirectional idle timeout must close silent fallback promptly")
    .expect("idle close terminates cleanly as EndOfStream");
    assert_eq!(result, AuthenticatedRelayTermination::EndOfStream);
    assert!(
        started.elapsed() < Duration::from_secs(2),
        "idle close took unexpectedly long: {:?}",
        started.elapsed()
    );
    assert_eq!(
        client_state.lock().expect("lock client state").shutdowns,
        1,
        "bidirectional idle timeout must issue graceful TCP shutdown toward client"
    );
    assert_eq!(
        target_state.lock().expect("lock target state").shutdowns,
        1,
        "bidirectional idle timeout must issue graceful TCP shutdown toward target"
    );
}

#[tokio::test]
async fn post_client_eof_streaming_target_refreshes_drain_idle_without_truncation() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let observer = RealityServerAsyncObserver::default();
    let (mut client_peer, client_relay) = tokio::io::duplex(4096);
    let (mut target_peer, target_relay) = tokio::io::duplex(4096);

    let relay_obs = observer.clone();
    let relay_task = tokio::spawn(async move {
        relay_fallback_io_with_limits_and_timeouts(
            client_relay,
            target_relay,
            std::io::Cursor::new(Vec::<u8>::new()),
            CancellationToken::new(),
            &relay_obs,
            RealityServerFallbackLimits::default(),
            Duration::from_millis(400),
            Duration::from_secs(10),
        )
        .await
    });

    client_peer
        .write_all(b"GET /half-close HTTP/1.0\r\n\r\n")
        .await
        .expect("client writes request");
    client_peer
        .shutdown()
        .await
        .expect("client sends clean FIN");

    let target_task = tokio::spawn(async move {
        let mut req = Vec::new();
        target_peer
            .read_to_end(&mut req)
            .await
            .expect("target reads request and FIN");
        assert_eq!(req, b"GET /half-close HTTP/1.0\r\n\r\n");
        // Stream 4 chunks spaced 150 ms apart (~600 ms > 400 ms post-EOF idle timeout).
        for chunk in [b"resp-1-", b"resp-2-", b"resp-3-", b"resp-4!"] {
            tokio::time::sleep(Duration::from_millis(150)).await;
            target_peer
                .write_all(chunk)
                .await
                .expect("target writes response chunk");
        }
        target_peer.shutdown().await.expect("target sends FIN");
    });

    let mut received = Vec::new();
    tokio::time::timeout(Duration::from_secs(3), client_peer.read_to_end(&mut received))
        .await
        .expect("client receives full streamed response")
        .expect("client read succeeds");
    assert_eq!(received, b"resp-1-resp-2-resp-3-resp-4!");

    target_task.await.expect("target task joins");
    let result = tokio::time::timeout(Duration::from_secs(2), relay_task)
        .await
        .expect("relay finishes cleanly")
        .expect("relay task joins")
        .expect("streaming half-close relay succeeds");
    assert_eq!(result, AuthenticatedRelayTermination::EndOfStream);
}

#[tokio::test]
async fn active_traffic_refreshes_bidirectional_fallback_idle_timeout() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let observer = RealityServerAsyncObserver::default();
    let (mut client_peer, client_relay) = tokio::io::duplex(4096);
    let (mut target_peer, target_relay) = tokio::io::duplex(4096);

    let relay_obs = observer.clone();
    let relay_task = tokio::spawn(async move {
        relay_fallback_io_with_limits_and_timeouts(
            client_relay,
            target_relay,
            std::io::Cursor::new(Vec::<u8>::new()),
            CancellationToken::new(),
            &relay_obs,
            RealityServerFallbackLimits::default(),
            Duration::from_secs(2),
            Duration::from_millis(400),
        )
        .await
    });

    // Send 4 round-trips spaced 150 ms apart (total ~600 ms > 400 ms idle timeout).
    // Each byte transferred must refresh the bidirectional idle deadline.
    for round in 0..4u8 {
        tokio::time::sleep(Duration::from_millis(150)).await;
        client_peer
            .write_all(&[round])
            .await
            .expect("client writes heartbeat byte");
        let mut from_client = [0u8; 1];
        target_peer
            .read_exact(&mut from_client)
            .await
            .expect("target reads heartbeat byte");
        assert_eq!(from_client, [round]);

        target_peer
            .write_all(&[round.wrapping_add(0x10)])
            .await
            .expect("target writes echo byte");
        let mut from_target = [0u8; 1];
        client_peer
            .read_exact(&mut from_target)
            .await
            .expect("client reads echo byte");
        assert_eq!(from_target, [round.wrapping_add(0x10)]);
    }

    client_peer.shutdown().await.expect("client shuts down");
    target_peer.shutdown().await.expect("target shuts down");
    let result = tokio::time::timeout(Duration::from_secs(2), relay_task)
        .await
        .expect("relay finishes after both peers close")
        .expect("relay task joins")
        .expect("active relay succeeds without idle timeout");
    assert_eq!(result, AuthenticatedRelayTermination::EndOfStream);
    let snap = observer.snapshot();
    assert_eq!(snap.fallback_uplink_accepted_bytes, 4);
    assert_eq!(snap.fallback_downlink_accepted_bytes, 4);
}

#[test]
fn pre_handoff_failure_counters_and_dest_warn_rate_limit_work_deterministically() {
    use crate::reality_server_async_observe::{
        REALITY_DEST_WARN_LOG_INTERVAL, RealityPreHandoffFailureStage,
    };

    let observer = RealityServerAsyncObserver::default();
    observer.pre_handoff_failure(RealityPreHandoffFailureStage::ClientHello);
    observer.pre_handoff_failure(RealityPreHandoffFailureStage::TargetDial);
    observer.pre_handoff_failure(RealityPreHandoffFailureStage::TargetDial);
    observer.pre_handoff_failure(RealityPreHandoffFailureStage::TargetObservation);
    observer.pre_handoff_failure(RealityPreHandoffFailureStage::OuterTls);

    let snap = observer.snapshot();
    assert_eq!(snap.client_hello_failures, 1);
    assert_eq!(snap.target_dial_failures, 2);
    assert_eq!(snap.target_observation_failures, 1);
    assert_eq!(snap.outer_tls_failures, 1);

    let t0 = Instant::now();
    assert_eq!(
        observer.take_dest_warn_emission(t0, REALITY_DEST_WARN_LOG_INTERVAL),
        Some(0)
    );
    assert_eq!(
        observer.take_dest_warn_emission(
            t0 + Duration::from_secs(1),
            REALITY_DEST_WARN_LOG_INTERVAL
        ),
        None
    );
    assert_eq!(
        observer.take_dest_warn_emission(
            t0 + Duration::from_secs(4),
            REALITY_DEST_WARN_LOG_INTERVAL
        ),
        None
    );
    assert_eq!(
        observer.take_dest_warn_emission(
            t0 + REALITY_DEST_WARN_LOG_INTERVAL,
            REALITY_DEST_WARN_LOG_INTERVAL
        ),
        Some(2)
    );
    assert_eq!(
        observer.take_dest_warn_emission(
            t0 + REALITY_DEST_WARN_LOG_INTERVAL + Duration::from_secs(5),
            REALITY_DEST_WARN_LOG_INTERVAL
        ),
        Some(0)
    );
}

#[test]
fn fallback_bulkhead_resolution_enforcement_and_warn_throttle() {
    use crate::reality_server_async_observe::{
        DEFAULT_REALITY_FALLBACK_MAX_CONNECTIONS, REALITY_DEST_WARN_LOG_INTERVAL,
        resolve_fallback_max_connections,
    };

    assert_eq!(
        resolve_fallback_max_connections(None, 8_192),
        Some(DEFAULT_REALITY_FALLBACK_MAX_CONNECTIONS)
    );
    assert_eq!(resolve_fallback_max_connections(None, 512), Some(128));
    assert_eq!(resolve_fallback_max_connections(None, 2), Some(1));
    assert_eq!(resolve_fallback_max_connections(Some(0), 8_192), None);
    assert_eq!(
        resolve_fallback_max_connections(Some(2_048), 8_192),
        Some(2_048)
    );

    let observer = RealityServerAsyncObserver::default();
    observer.configure_fallback_limit(Some(2), 8_192);
    assert_eq!(observer.configured_fallback_limit(), Some(2));

    let p1 = observer
        .try_acquire_fallback_permit()
        .expect("first fallback permit")
        .expect("bounded permit");
    let p2 = observer
        .try_acquire_fallback_permit()
        .expect("second fallback permit")
        .expect("bounded permit");
    assert!(observer.try_acquire_fallback_permit().is_err());
    assert_eq!(observer.snapshot().fallback_rejected_capacity, 1);

    drop(p1);
    let _p3 = observer
        .try_acquire_fallback_permit()
        .expect("permit released after drop")
        .expect("bounded permit");
    drop(p2);

    let t0 = Instant::now();
    assert_eq!(
        observer.take_fallback_capacity_warn_emission(t0, REALITY_DEST_WARN_LOG_INTERVAL),
        Some(0)
    );
    assert_eq!(
        observer.take_fallback_capacity_warn_emission(
            t0 + Duration::from_secs(2),
            REALITY_DEST_WARN_LOG_INTERVAL
        ),
        None
    );
    assert_eq!(
        observer.take_fallback_capacity_warn_emission(
            t0 + REALITY_DEST_WARN_LOG_INTERVAL,
            REALITY_DEST_WARN_LOG_INTERVAL
        ),
        Some(1)
    );

    // Explicit 0 disables the separate bulkhead gate.
    observer.configure_fallback_limit(Some(0), 8_192);
    assert_eq!(observer.configured_fallback_limit(), None);
    assert!(
        observer
            .try_acquire_fallback_permit()
            .expect("unlimited fallback gate")
            .is_none()
    );
}
