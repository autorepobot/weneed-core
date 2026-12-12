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
