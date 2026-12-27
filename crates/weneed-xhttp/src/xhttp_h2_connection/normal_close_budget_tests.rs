// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Unit scope: Budget is armed through observe with a supplied past start.
//! This does not stand in for the real TLS phase/timestamp qualification.
use super::*;
use std::io;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::task::Context;
use tokio::io::{AsyncWriteExt, DuplexStream, ReadBuf};

struct CountedIo {
    stream: DuplexStream,
    polls: Arc<AtomicUsize>,
}
impl AsyncRead for CountedIo {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buffer: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        self.polls.fetch_add(1, Ordering::Relaxed);
        Pin::new(&mut self.stream).poll_read(cx, buffer)
    }
}
impl AsyncWrite for CountedIo {
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, bytes: &[u8]) -> Poll<io::Result<usize>> {
        self.polls.fetch_add(1, Ordering::Relaxed);
        Pin::new(&mut self.stream).poll_write(cx, bytes)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.polls.fetch_add(1, Ordering::Relaxed);
        Pin::new(&mut self.stream).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.polls.fetch_add(1, Ordering::Relaxed);
        Pin::new(&mut self.stream).poll_shutdown(cx)
    }
}

#[tokio::test(flavor = "current_thread")]
async fn owner_cancellation_can_only_shorten_the_original_peer_close_deadline() {
    let started = Instant::now();
    let timer = tokio::time::sleep(Duration::ZERO);
    tokio::pin!(timer);
    let mut budget = Budget::default();
    let original = Duration::from_secs(600);
    budget.observe(Some(started), timer.as_mut(), original);
    let deadline = TokioInstant::from_std(started) + original;
    budget.limit_after_cancellation(timer.as_mut(), original * 2);
    assert_eq!(budget.deadline, Some(deadline));
    budget.limit_after_cancellation(timer.as_mut(), Duration::from_secs(4));
    let shortened = budget.deadline.expect("armed cancellation limit");
    assert!(shortened < deadline);
    assert_eq!(timer.deadline(), shortened);
    budget.observe(Some(Instant::now()), timer.as_mut(), original);
    budget.limit_after_cancellation(timer.as_mut(), original);
    assert_eq!(timer.deadline(), shortened);
    assert_eq!(budget.started_at, Some(started));
}

#[tokio::test(flavor = "current_thread")]
async fn expired_accept_budget_does_not_poll_original_duplex_h2_io() {
    let (server_io, mut peer) = tokio::io::duplex(4096);
    peer.write_all(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n").await.unwrap();
    peer.write_all(&[0, 0, 0, 4, 0, 0, 0, 0, 0]).await.unwrap();
    let polls = Arc::new(AtomicUsize::new(0));
    let mut connection = h2::server::Builder::new().handshake::<_, Bytes>(CountedIo {
        stream: server_io, polls: Arc::clone(&polls),
    }).await.unwrap();
    connection.enable_peer_close_wait();
    let timeout = super::super::XhttpH2ConnectionPolicy::default().shutdown_timeout();
    let started = Instant::now().checked_sub(timeout + Duration::from_secs(1)).unwrap();
    let timer = tokio::time::sleep(Duration::ZERO);
    tokio::pin!(timer);
    let mut budget = Budget::default();
    budget.observe(Some(started), timer.as_mut(), timeout);
    let expected_deadline = TokioInstant::from_std(started) + timeout;
    assert!(expected_deadline < TokioInstant::now());
    let before = polls.load(Ordering::Relaxed);
    let accepted = tokio::time::timeout(Duration::from_secs(1),
        budget.accept(&mut connection, timer.as_mut(), timeout)).await
        .expect("expired budget did not return");
    assert!(matches!(accepted, Err(Failure::TimedOut)));
    assert_eq!(polls.load(Ordering::Relaxed), before,
        "a known expired budget polled the original h2 IO before returning");
    assert_eq!(budget.deadline, Some(expected_deadline));
    assert_eq!(budget.started_at, Some(started));
    drop(connection);
    drop(peer);
}

struct RequestDropped(Arc<AtomicUsize>);
impl Drop for RequestDropped {
    fn drop(&mut self) { self.0.fetch_add(1, Ordering::Release); }
}

#[tokio::test(flavor = "current_thread")]
async fn owner_stop_during_peer_join_keeps_the_original_phase_and_aborts_once() {
    let mut requests = JoinSet::<RequestCompletion>::new();
    let dropped = Arc::new(AtomicUsize::new(0));
    let tracked = RequestDropped(dropped.clone());
    let (entered, entry) = tokio::sync::oneshot::channel();
    requests.spawn(async move {
        let _guard = tracked;
        entered.send(()).expect("waiting test");
        std::future::pending::<RequestCompletion>().await
    });
    entry.await.expect("pending request");
    let timer = tokio::time::sleep(Duration::ZERO);
    tokio::pin!(timer);
    let started = Instant::now();
    let mut budget = Budget::default();
    budget.observe(Some(started), timer.as_mut(), Duration::from_secs(600));
    let original = timer.deadline();
    let mut cancelled = std::future::ready(());
    let policy = XhttpH2ConnectionPolicy::default().with_cancellation_limit(Duration::ZERO);
    let mut report = XhttpH2ConnectionReport::default();
    let result = tokio::time::timeout(
        Duration::from_secs(30),
        join_requests(
            &mut requests,
            &mut report,
            timer.as_mut(),
            &mut budget,
            Some((&mut cancelled, policy)),
        ),
    )
    .await
    .expect("cancellation must not wait for the original peer timeout");
    assert!(matches!(
        result,
        Err(ConnectionLoopFailure::NormalCloseTimedOut { started: actual, deadline })
            if actual == started && deadline == timer.deadline().into_std()
    ));
    assert!(timer.deadline() < original);
    assert!(requests.is_empty());
    assert_eq!(dropped.load(Ordering::Acquire), 1);
    assert_eq!(report.requests_aborted(), 1);
    assert_eq!(report.drain_timeouts(), 1);
    assert_eq!(report.request_panics(), 0);
}

#[tokio::test(flavor = "current_thread")]
async fn request_join_reuses_partly_consumed_original_close_deadline() {
    let timeout = super::super::XhttpH2ConnectionPolicy::default().shutdown_timeout();
    let remaining = Duration::from_secs(1);
    assert!(timeout > remaining);
    let started = Instant::now().checked_sub(timeout.checked_sub(remaining).unwrap()).unwrap();
    let timer = tokio::time::sleep(Duration::ZERO);
    tokio::pin!(timer);
    let mut budget = Budget::default();
    budget.observe(Some(started), timer.as_mut(), timeout);
    let original_deadline = TokioInstant::from_std(started) + timeout;
    let mut requests = JoinSet::<RequestCompletion>::new();
    let dropped = Arc::new(AtomicUsize::new(0));
    let task_dropped = Arc::clone(&dropped);
    let (entered, entry) = tokio::sync::oneshot::channel();
    requests.spawn(async move {
        let _owner = RequestDropped(task_dropped);
        entered.send(()).unwrap();
        std::future::pending::<RequestCompletion>().await
    });
    entry.await.unwrap();
    let join_started = Instant::now();
    assert!(TokioInstant::from_std(join_started) < original_deadline,
        "unit setup consumed the remaining budget before join began");
    // A later observation/caller cannot refresh the first stored phase budget.
    budget.observe(Some(join_started), timer.as_mut(), timeout);
    assert_eq!(budget.deadline, Some(original_deadline));
    let mut report = XhttpH2ConnectionReport::default();
    // Fixture watchdog is shorter than a renewed default5s, longer than the
    // original1s remainder. It never causes the product task abortion.
    let result = tokio::time::timeout(Duration::from_secs(3),
        join_requests(&mut requests, &mut report, timer.as_mut(), &mut budget, None)).await
        .expect("request join replaced the remaining budget with a fresh timeout");
    match result {
        Err(ConnectionLoopFailure::NormalCloseTimedOut { started: actual_start, deadline }) => {
            assert_eq!(actual_start, started);
            assert_eq!(deadline, original_deadline.into_std());
            assert_eq!(deadline.duration_since(actual_start), timeout);
            assert!(Instant::now() >= deadline);
            assert!(deadline < join_started + timeout);
        }
        _ => panic!("pending request did not preserve the typed original deadline"),
    }
    assert!(requests.is_empty(), "original aborted request was not joined");
    assert_eq!(dropped.load(Ordering::Acquire), 1);
    assert_eq!(report.drain_timeouts, 1);
    assert_eq!(report.requests_aborted, 1);
    assert_eq!(report.request_panics, 0);
    assert!(report.last_shutdown_failure().is_some());
}
