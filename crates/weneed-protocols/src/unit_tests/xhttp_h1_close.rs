// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::*;
use crate::raw_tls_async::RawTlsEof;
use std::future::poll_fn;
use tokio::time::advance;

enum Action {
    Blocked,
    Error(io::Error),
    Finish,
    TrailingData,
}

struct Script {
    send: Action,
    read: Action,
    writes: usize,
    reads: usize,
}

impl Script {
    fn new(send: Action, read: Action) -> Self {
        Self {
            send,
            read,
            writes: 0,
            reads: 0,
        }
    }
}

impl AsyncRead for Script {
    fn poll_read(
        mut self: Pin<&mut Self>,
        _: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        self.reads += 1;
        if matches!(self.read, Action::Blocked) {
            return Poll::Pending;
        }
        match std::mem::replace(&mut self.read, Action::Finish) {
            Action::Error(error) => Poll::Ready(Err(error)),
            Action::TrailingData => {
                buf.put_slice(b"x");
                Poll::Ready(Ok(()))
            }
            _ => Poll::Ready(Ok(())),
        }
    }
}

impl AsyncWrite for Script {
    fn poll_write(self: Pin<&mut Self>, _: &mut Context<'_>, _: &[u8]) -> Poll<io::Result<usize>> {
        Poll::Ready(Err(io::ErrorKind::PermissionDenied.into()))
    }
    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.writes += 1;
        if matches!(self.send, Action::Blocked) {
            return Poll::Pending;
        }
        if let Action::Error(e) = std::mem::replace(&mut self.send, Action::Finish) {
            return Poll::Ready(Err(e));
        }
        Poll::Ready(Ok(()))
    }
}

async fn pending(close: &mut Shutdown, socket: &mut Script) {
    poll_fn(|cx| {
        assert!(close.poll(cx, socket).is_pending());
        Poll::Ready(())
    })
    .await;
}

async fn execute(socket: &mut Script) -> io::Result<PeerEnd> {
    let mut close = Shutdown::new(Duration::from_secs(1), true);
    poll_fn(|cx| close.poll(cx, socket)).await
}

#[tokio::test(start_paused = true)]
async fn resumed_observation_never_reissues_a_write_or_restarts_the_clock() {
    for late in [false, true] {
        let mut peer = Script::new(Action::Error(io::ErrorKind::ConnectionReset.into()), Action::Finish);
        let deadline = Instant::now() + PEER_GRACE;
        if late {
            advance(Duration::from_secs(1)).await;
        }
        let mut close = Shutdown::new(PEER_GRACE, true);
        close.resume_observation(deadline);
        let end = poll_fn(|cx| close.poll(cx, &mut peer)).await.expect("peer observation");
        assert_eq!(end, if late { PeerEnd::Deadline } else { PeerEnd::Confirmed });
        assert_eq!(peer.writes, 0);
        assert_eq!(peer.reads, usize::from(!late));
    }
}

#[cfg(feature = "udp-relay")]
#[tokio::test(start_paused = true)]
async fn withdrawing_datagrams_tolerates_in_flight_replies_but_never_a_truncated_record() {
    let mut peer = Script::new(Action::Finish, Action::TrailingData);
    let mut close = Shutdown::new(Duration::from_secs(3), true);
    let outcome = poll_fn(|cx| close.poll_withdrawal(cx, &mut peer)).await.expect("notification");
    assert_eq!(outcome, PeerEnd::Confirmed);
    assert_eq!(peer.writes, 1);
    assert_eq!(peer.reads, 2);
    let error = io::Error::new(io::ErrorKind::UnexpectedEof, RawTlsEof::TruncatedRecord);
    let mut peer = Script::new(Action::Finish, Action::Error(error));
    let mut close = Shutdown::new(Duration::from_secs(3), true);
    let error = poll_fn(|cx| close.poll_withdrawal(cx, &mut peer)).await.expect_err("partial TLS");
    assert_eq!(error.kind(), io::ErrorKind::UnexpectedEof);
}

#[tokio::test(start_paused = true)]
async fn mandatory_shutdown_does_not_turn_write_failures_into_peer_observations() {
    for kind in [
        io::ErrorKind::ConnectionReset,
        io::ErrorKind::BrokenPipe,
        io::ErrorKind::PermissionDenied,
    ] {
        let mut socket = Script::new(Action::Error(kind.into()), Action::Finish);
        assert_eq!(
            execute(&mut socket)
                .await
                .expect_err("local failure")
                .kind(),
            kind
        );
        assert_eq!(socket.reads, 0);
    }
    let mut socket = Script::new(Action::Blocked, Action::Finish);
    assert_eq!(
        execute(&mut socket)
            .await
            .expect_err("mandatory shutdown stalled")
            .kind(),
        io::ErrorKind::TimedOut
    );
    assert_eq!(socket.reads, 0);
}

#[tokio::test(start_paused = true)]
async fn peer_observation_reuses_the_local_deadline_and_never_repeats_shutdown() {
    let mut close = Shutdown::new(PEER_GRACE, true);
    let initial = close.deadline.deadline();
    let mut socket = Script::new(Action::Blocked, Action::Blocked);
    pending(&mut close, &mut socket).await;
    advance(PEER_GRACE / 2).await;
    socket.send = Action::Finish;
    pending(&mut close, &mut socket).await;
    assert_eq!(close.deadline.deadline(), initial);
    let after_send = socket.writes;
    let event = poll_fn(|cx| close.poll(cx, &mut socket))
        .await
        .expect("peer deadline");
    assert_eq!(event, PeerEnd::Deadline);
    assert_eq!(socket.writes, after_send);
    assert_eq!(close.deadline.deadline(), initial);
}

#[tokio::test(start_paused = true)]
async fn cancellation_skips_only_the_optional_observation() {
    for cancel_before_send in [false, true] {
        let mut close = Shutdown::new(Duration::from_secs(60), true);
        let mut socket = Script::new(Action::Finish, Action::Blocked);
        if !cancel_before_send {
            pending(&mut close, &mut socket).await;
        }
        close.skip_observation();
        assert_eq!(
            poll_fn(|cx| close.poll(cx, &mut socket))
                .await
                .expect("shutdown"),
            PeerEnd::NotRequested
        );
        assert_eq!(socket.writes, 1);
        assert_eq!(socket.reads, usize::from(!cancel_before_send));
    }
}

#[tokio::test(start_paused = true)]
async fn unclassified_eof_is_not_proof_of_a_complete_tls_record() {
    let mut peer = Script::new(Action::Finish, Action::Error(io::ErrorKind::UnexpectedEof.into()));
    assert_eq!(execute(&mut peer).await.expect_err("unproven TLS end").kind(), io::ErrorKind::UnexpectedEof);
}

#[tokio::test(start_paused = true)]
async fn peer_disconnect_and_truncation_are_distinct_after_a_complete_response() {
    let mut done = Script::new(Action::Finish, Action::Finish);
    assert_eq!(
        execute(&mut done).await.expect("peer shutdown"),
        PeerEnd::Confirmed
    );
    for e in [
        io::Error::from(io::ErrorKind::ConnectionReset),
        io::Error::new(io::ErrorKind::UnexpectedEof, RawTlsEof::MissingCloseNotify),
    ] {
        let kind = e.kind();
        let mut socket = Script::new(Action::Finish, Action::Error(e));
        assert_eq!(
            execute(&mut socket).await.expect("late disconnect"),
            PeerEnd::Disconnect(kind)
        );
    }
    for e in [
        io::Error::from(io::ErrorKind::InvalidData),
        io::Error::new(io::ErrorKind::ConnectionAborted, "local failure"),
        io::Error::new(io::ErrorKind::UnexpectedEof, RawTlsEof::TruncatedRecord),
    ] {
        let kind = e.kind();
        let mut socket = Script::new(Action::Finish, Action::Error(e));
        assert_eq!(
            execute(&mut socket)
                .await
                .expect_err("not a peer disconnect")
                .kind(),
            kind
        );
    }
    let mut socket = Script::new(Action::Finish, Action::TrailingData);
    assert_eq!(
        execute(&mut socket)
            .await
            .expect_err("unexpected bytes")
            .kind(),
        io::ErrorKind::InvalidData
    );
}
