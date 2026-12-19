// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Production relay deadline controls using memory I/O only.
use super::{WsOptions, WsRole, WsStream, shared_with_maintenance};
use crate::raw_server_async_observe::RawServerAsyncObserver;
use crate::raw_server_async_relay::relay_ws_directions;
use weneed_reality_server_flight::CancellationToken;
use std::future::{Future, poll_fn};
use std::io;
use std::pin::Pin;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Wake};
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf};

const PAYLOAD: &[u8] = b"accepted-vless-prefix-before-peer-close";
const ACCEPTED: usize = 3;

#[derive(Default)]
struct TargetFacts {
    accepted: Mutex<Vec<u8>>,
    pending_writes: AtomicUsize,
    pending_reads: AtomicUsize,
    drops: AtomicUsize,
}

struct PendingTarget(Arc<TargetFacts>);

impl AsyncRead for PendingTarget {
    fn poll_read(
        self: Pin<&mut Self>,
        _: &mut Context<'_>,
        _: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        self.0.pending_reads.fetch_add(1, Ordering::AcqRel);
        Poll::Pending
    }
}

impl AsyncWrite for PendingTarget {
    fn poll_write(
        self: Pin<&mut Self>,
        _: &mut Context<'_>,
        input: &[u8],
    ) -> Poll<io::Result<usize>> {
        let mut accepted = self.0.accepted.lock().unwrap();
        if !accepted.is_empty() {
            self.0.pending_writes.fetch_add(1, Ordering::AcqRel);
            return Poll::Pending;
        }
        let count = ACCEPTED.min(input.len());
        accepted.extend_from_slice(&input[..count]);
        Poll::Ready(Ok(count))
    }

    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        panic!("the pending target tail must not be reported as fully delivered")
    }
}

impl Drop for PendingTarget {
    fn drop(&mut self) {
        self.0.drops.fetch_add(1, Ordering::AcqRel);
    }
}

#[tokio::test(flavor = "current_thread")]
#[allow(
    clippy::too_many_lines,
    clippy::large_futures,
    reason = "One original relay and same-owner maintenance remain alive across the real peer Close barrier"
)]
async fn server_peer_close_bounds_pending_target_write_before_any_relay_eof() {
    let options = WsOptions {
        host: "relay-budget.test".into(),
        close_timeout: Duration::from_millis(120),
        ..WsOptions::default()
    };
    let (server_io, peer_io) = tokio::io::duplex(4096);
    let stream = WsStream::from_upgraded(
        server_io,
        WsRole::Server,
        options.clone(),
        Vec::new(),
        Vec::new(),
        CancellationToken::new(),
    )
    .unwrap();
    let mut peer = WsStream::from_upgraded(
        peer_io,
        WsRole::Client,
        options,
        Vec::new(),
        Vec::new(),
        CancellationToken::new(),
    )
    .unwrap();
    let (facade, mut maintenance) = shared_with_maintenance(stream);
    let inspection = facade.clone();
    let weak = Arc::downgrade(&inspection.inner);
    let close_budget = maintenance.close_budget();
    let (mut client_reader, mut client_writer) = tokio::io::split(facade);
    let target = Arc::new(TargetFacts::default());
    let (mut target_reader, mut target_writer) = tokio::io::split(PendingTarget(target.clone()));
    let cancellation = CancellationToken::new();
    let observer = RawServerAsyncObserver::new(1, 1);
    let mut relay = Box::pin(relay_ws_directions(
        &mut client_reader,
        &mut client_writer,
        &mut target_reader,
        &mut target_writer,
        PAYLOAD,
        &cancellation,
        &observer,
        &close_budget,
    ));
    poll_fn(|cx| {
        assert!(relay.as_mut().poll(cx).is_pending());
        Poll::Ready(())
    })
    .await;
    assert_eq!(*target.accepted.lock().unwrap(), PAYLOAD[..ACCEPTED]);
    assert!(target.pending_writes.load(Ordering::Acquire) > 0);
    assert!(target.pending_reads.load(Ordering::Acquire) > 0);
    assert!(
        inspection
            .inner
            .lock()
            .unwrap()
            .deadlines
            .close_deadline()
            .is_none()
    );

    let mut peer_closed = false;
    let mut peer_close = Box::pin(peer.shutdown());
    tokio::time::timeout(
        Duration::from_secs(1),
        poll_fn(|cx| {
            if !peer_closed {
                match peer_close.as_mut().poll(cx) {
                    Poll::Ready(result) => {
                        result.unwrap();
                        peer_closed = true;
                    }
                    Poll::Pending => {}
                }
            }
            assert!(Pin::new(&mut maintenance).poll(cx).is_pending());
            let owner = inspection.inner.lock().unwrap();
            if peer_closed && owner.close_flags.received && owner.close_flags.sent {
                Poll::Ready(())
            } else {
                Poll::Pending
            }
        }),
    )
    .await
    .expect("both actual WS parsers must exchange Close before observing the budget");
    drop(peer_close);
    let original_deadline = inspection
        .inner
        .lock()
        .unwrap()
        .deadlines
        .close_deadline()
        .unwrap();
    assert!(Instant::now() < original_deadline, "barrier must precede D");
    // The watchdog is deliberately well after D. It only reports a failure;
    // a passing production future must wake and return near its own D.
    let outcome = tokio::time::timeout_at(
        (original_deadline + Duration::from_millis(400)).into(),
        async {
            tokio::select! {
                biased;
                result = &mut relay => (result, Instant::now()),
                () = &mut maintenance => unreachable!("maintenance has no independent terminal"),
            }
        },
    )
    .await;
    drop(relay);
    drop((client_reader, client_writer, target_reader, target_writer));
    assert_eq!(target.drops.load(Ordering::Acquire), 1);
    assert_eq!(*target.accepted.lock().unwrap(), PAYLOAD[..ACCEPTED]);
    assert_eq!(
        observer.snapshot().application_bytes_read,
        u64::try_from(PAYLOAD.len()).unwrap()
    );
    let deadline_after = inspection.inner.lock().unwrap().deadlines.close_deadline();
    let retirement = maintenance.join_retirement().await;
    drop((inspection, maintenance, peer));
    assert!(
        weak.upgrade().is_none(),
        "the original WS owner must be released"
    );
    eprintln!(
        "WS_RELAY_PENDING_TARGET outcome={outcome:?} deadline_unchanged={} accepted={} target_drops=1 retirement={:?}",
        deadline_after == Some(original_deadline),
        ACCEPTED,
        retirement.snapshot
    );
    let (result, returned_at) = outcome.expect(
        "production relay outlived the first peer Close deadline while target IO stayed Pending",
    );
    assert_eq!(result.unwrap_err().kind(), io::ErrorKind::TimedOut);
    assert_eq!(deadline_after, Some(original_deadline));
    assert!(returned_at >= original_deadline);
    assert!(
        returned_at < original_deadline + Duration::from_millis(200),
        "the outer watchdog must not provide the production wakeup"
    );
}

#[derive(Default)]
struct WakeCounter(AtomicUsize);

impl Wake for WakeCounter {
    fn wake(self: Arc<Self>) {
        self.0.fetch_add(1, Ordering::AcqRel);
    }
}

#[tokio::test(flavor = "current_thread")]
async fn close_budget_waiter_is_woken_when_first_close_begins_without_other_io_waiters() {
    let (io, _peer) = tokio::io::duplex(1);
    let stream = WsStream::from_upgraded(
        io,
        WsRole::Server,
        WsOptions::default(),
        Vec::new(),
        Vec::new(),
        CancellationToken::new(),
    )
    .unwrap();
    let (facade, maintenance) = shared_with_maintenance(stream);
    let budget = maintenance.close_budget();
    let wake = Arc::new(WakeCounter::default());
    let waker = std::task::Waker::from(wake.clone());
    let mut context = Context::from_waker(&waker);
    let mut expired = std::pin::pin!(budget.expired());
    assert!(expired.as_mut().poll(&mut context).is_pending());
    assert!(
        facade
            .inner
            .lock()
            .unwrap()
            .deadlines
            .close_deadline()
            .is_none()
    );
    let first = budget.begin();
    assert!(
        wake.0.load(Ordering::Acquire) > 0,
        "a budget-only waiter must observe first Close even when neither WS direction nor maintenance has registered a waker"
    );
    assert_eq!(
        budget.begin(),
        first,
        "later intent must retain the first D"
    );
}

struct PendingFlushTarget(Arc<TargetFacts>);

impl AsyncWrite for PendingFlushTarget {
    fn poll_write(
        self: Pin<&mut Self>,
        _: &mut Context<'_>,
        input: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.0.accepted.lock().unwrap().extend_from_slice(input);
        Poll::Ready(Ok(input.len()))
    }

    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.0.pending_writes.fetch_add(1, Ordering::AcqRel);
        Poll::Pending
    }

    fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

impl Drop for PendingFlushTarget {
    fn drop(&mut self) {
        self.0.drops.fetch_add(1, Ordering::AcqRel);
    }
}

#[tokio::test(flavor = "current_thread")]
#[allow(
    clippy::large_futures,
    reason = "The production relay retains its original buffers"
)]
async fn server_final_target_flush_stays_bounded_by_the_first_read_eof() {
    // Generic production relay policy control. The WS holder supplies its
    // actual close budget; sink/empty do not claim a WS protocol exchange.
    let (io, _peer) = tokio::io::duplex(1);
    let stream = WsStream::from_upgraded(
        io,
        WsRole::Server,
        WsOptions {
            close_timeout: Duration::from_millis(120),
            ..WsOptions::default()
        },
        Vec::new(),
        Vec::new(),
        CancellationToken::new(),
    )
    .unwrap();
    let (facade, maintenance) = shared_with_maintenance(stream);
    let budget = maintenance.close_budget();
    let target = Arc::new(TargetFacts::default());
    let mut writer = PendingFlushTarget(target.clone());
    let mut client_reader = tokio::io::empty();
    let mut client_writer = tokio::io::sink();
    let mut target_reader = tokio::io::empty();
    let cancellation = CancellationToken::new();
    let observer = RawServerAsyncObserver::new(1, 1);
    let mut relay = Box::pin(relay_ws_directions(
        &mut client_reader,
        &mut client_writer,
        &mut target_reader,
        &mut writer,
        PAYLOAD,
        &cancellation,
        &observer,
        &budget,
    ));
    poll_fn(|cx| {
        assert!(relay.as_mut().poll(cx).is_pending());
        Poll::Ready(())
    })
    .await;
    let first = facade
        .inner
        .lock()
        .unwrap()
        .deadlines
        .close_deadline()
        .unwrap();
    assert!(
        target.pending_writes.load(Ordering::Acquire) > 0,
        "the final flush must actually be Pending"
    );
    let outcome =
        tokio::time::timeout_at((first + Duration::from_millis(400)).into(), &mut relay).await;
    let returned_at = Instant::now();
    drop(relay);
    drop(writer);
    assert_eq!(target.drops.load(Ordering::Acquire), 1);
    assert_eq!(
        *target.accepted.lock().unwrap(),
        PAYLOAD,
        "accepted bytes must not be retried"
    );
    assert_eq!(
        outcome.unwrap().unwrap_err().kind(),
        io::ErrorKind::TimedOut
    );
    assert_eq!(
        facade.inner.lock().unwrap().deadlines.close_deadline(),
        Some(first)
    );
    assert!(returned_at >= first && returned_at < first + Duration::from_millis(200));
}

#[cfg(windows)]
const CONNECTION_RESET_CODE: i32 = 10054; // WSAECONNRESET
#[cfg(unix)]
const CONNECTION_RESET_CODE: i32 = libc::ECONNRESET;

struct ResetReader;

impl AsyncRead for ResetReader {
    fn poll_read(
        self: Pin<&mut Self>,
        _: &mut Context<'_>,
        _: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Poll::Ready(Err(io::Error::from_raw_os_error(CONNECTION_RESET_CODE)))
    }
}

#[tokio::test(flavor = "current_thread")]
#[allow(
    clippy::large_futures,
    reason = "Exercise the original production arbitration order"
)]
async fn server_ready_read_error_and_cancellation_keep_priority_over_expired_close_budget() {
    for cancelled in [false, true] {
        let (io, _peer) = tokio::io::duplex(1);
        let stream = WsStream::from_upgraded(
            io,
            WsRole::Server,
            WsOptions {
                close_timeout: Duration::from_millis(1),
                ..WsOptions::default()
            },
            Vec::new(),
            Vec::new(),
            CancellationToken::new(),
        )
        .unwrap();
        let (_facade, maintenance) = shared_with_maintenance(stream);
        let budget = maintenance.close_budget();
        let deadline = budget.begin();
        tokio::time::sleep_until((deadline + Duration::from_millis(10)).into()).await;
        let cancellation = CancellationToken::new();
        if cancelled {
            cancellation.cancel();
        }
        let result = relay_ws_directions(
            &mut ResetReader,
            &mut tokio::io::sink(),
            &mut tokio::io::empty(),
            &mut tokio::io::sink(),
            &[],
            &cancellation,
            &RawServerAsyncObserver::new(1, 1),
            &budget,
        )
        .await;
        if cancelled {
            assert!(matches!(
                result.unwrap(),
                weneed_reality_server_runtime::AuthenticatedRelayTermination::Cancelled
            ));
        } else {
            let error = result.unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::ConnectionReset);
            assert_eq!(error.raw_os_error(), Some(CONNECTION_RESET_CODE));
        }
    }
}
