// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::termination::{InputFailure, supervise};
use super::{
    AsyncRawSocksSessionTermination as End, AsyncSocksSessionEvent, AsyncSocksSessionObserver,
    CancellationToken, Command, ServerWireMsg, WireRetirement,
};
use std::io;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWrite};
use tokio::sync::{Notify, mpsc};
use weneed_anytls_session::encode_frame;

#[derive(Default)]
pub(super) struct RetirementRecorder(Mutex<Vec<WireRetirement>>);
impl RetirementRecorder {
    pub(super) fn events(&self) -> Vec<WireRetirement> {
        self.0.lock().expect("observations").clone()
    }
}

impl AsyncSocksSessionObserver for RetirementRecorder {
    fn observe(&self, _: AsyncSocksSessionEvent, _: Instant) {}
    fn observe_anytls_retirement(&self, event: WireRetirement) {
        self.0.lock().expect("observations").push(event);
    }
}

const BOUND: Duration = Duration::from_secs(30);

fn payload() -> ServerWireMsg {
    ServerWireMsg::Data {
        sid: 7,
        data: b"admitted".to_vec(),
    }
}

struct Fault {
    started: Arc<Notify>,
    stop: CancellationToken,
    fail_now: bool,
    kind: Option<io::ErrorKind>,
}

impl AsyncWrite for Fault {
    fn poll_write(self: Pin<&mut Self>, _: &mut Context<'_>, _: &[u8]) -> Poll<io::Result<usize>> {
        self.started.notify_one();
        if !self.fail_now && !self.stop.is_cancelled() {
            return Poll::Pending;
        }
        let Some(kind) = self.kind else {
            // Deliberately unwind the child task to exercise the join barrier.
            panic!("injected writer task panic");
        };
        Poll::Ready(Err(kind.into()))
    }
    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
    fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

async fn inject(
    end: End,
    kind: Option<io::ErrorKind>,
    fail_now: bool,
) -> (io::Result<io::Result<End>>, Vec<WireRetirement>) {
    let stop = CancellationToken::new();
    let started = Arc::new(Notify::new());
    let wire = Fault {
        started: Arc::clone(&started),
        stop: stop.clone(),
        fail_now,
        kind,
    };
    let (tx, rx) = mpsc::channel(1);
    tx.try_send(payload()).expect("write");
    let input = async {
        started.notified().await;
        Ok(end)
    };
    let observed = RetirementRecorder::default();
    let output = tokio::time::timeout(BOUND, supervise(&stop, input, wire, rx, None, &observed))
        .await
        .expect("join writer");
    assert!(tx.is_closed());
    (output, observed.events())
}

#[tokio::test(start_paused = true)]
async fn only_peer_disconnects_observed_during_confirmed_cancellation_are_secondary() {
    for kind in [io::ErrorKind::BrokenPipe, io::ErrorKind::ConnectionReset] {
        let (after, events) = inject(End::Cancelled, Some(kind), false).await;
        assert_eq!(after.expect("cancelled").expect("input"), End::Cancelled);
        assert_eq!(events, [WireRetirement::CancelledPeerClosed]);
        for (end, early) in [(End::Cancelled, true), (End::DirectionsClosed, false)] {
            let (result, events) = inject(end, Some(kind), early).await;
            assert_eq!(
                result.expect_err("preserved transport failure").kind(),
                kind
            );
            assert_eq!(events, []);
        }
    }
    for kind in [io::ErrorKind::TimedOut, io::ErrorKind::InvalidData] {
        let (result, events) = inject(End::Cancelled, Some(kind), false).await;
        assert_eq!(result.expect_err("real transport failure").kind(), kind);
        assert_eq!(events, []);
    }
    let (result, events) = inject(End::Cancelled, None, false).await;
    let failure = result.expect_err("writer panic");
    assert!(
        failure
            .get_ref()
            .and_then(|e| e.downcast_ref::<tokio::task::JoinError>())
            .is_some_and(tokio::task::JoinError::is_panic)
    );
    assert_eq!(events, []);
}

#[tokio::test(start_paused = true)]
async fn normal_input_end_never_hides_a_blocked_output() {
    let (wire, mut peer) = tokio::io::duplex(1);
    let (tx, rx) = mpsc::channel(1);
    tx.try_send(payload()).expect("first payload");
    let cancel = CancellationToken::new();
    let input = async {
        assert_eq!(peer.read_u8().await.expect("partial"), Command::Psh.as_u8());
        Ok(End::DirectionsClosed)
    };
    let obs = RetirementRecorder::default();
    let error = tokio::time::timeout(BOUND, supervise(&cancel, input, wire, rx, None, &obs))
        .await
        .expect("joined")
        .expect_err("incomplete write");
    assert_eq!(error.kind(), io::ErrorKind::TimedOut);
    assert!(tx.is_closed());
    assert_eq!(obs.events(), []);
}

#[tokio::test(start_paused = true)]
async fn protocol_fault_keeps_its_source_and_alert_cannot_overtake_a_partial_frame() {
    for blocked in [true, false] {
        let (wire, mut peer) = tokio::io::duplex(1);
        let (tx, rx) = mpsc::channel(1);
        tx.try_send(payload()).expect("first payload");
        let stop = CancellationToken::new();
        let obs = RetirementRecorder::default();
        let (trigger, ready) = tokio::sync::oneshot::channel();
        let input = async {
            ready.await.expect("frame started");
            tx.try_send(payload()).expect("saturate queue");
            Err(InputFailure::frame(io::Error::new(
                io::ErrorKind::InvalidData,
                "original cause",
            )))
        };
        let read = async {
            let first = peer.read_u8().await.expect("partial header");
            trigger.send(()).expect("release input");
            stop.cancelled().await;
            let mut bytes = vec![first];
            if !blocked {
                peer.read_to_end(&mut bytes).await.expect("wire EOF");
            }
            bytes
        };
        let (outcome, mut bytes) = tokio::time::timeout(BOUND, async {
            tokio::join!(supervise(&stop, input, wire, rx, None, &obs), read)
        })
        .await
        .expect("bounded alert and cleanup");
        let error = outcome
            .expect("preserved input outcome")
            .expect_err("bad frame");
        assert_eq!(error.to_string(), "original cause");
        assert!(tx.is_closed());
        if blocked {
            peer.read_to_end(&mut bytes).await.expect("driver dropped");
            assert!(bytes.len() < weneed_anytls_session::FRAME_HEADER_LEN);
            assert_eq!(bytes.first(), Some(&Command::Psh.as_u8()));
            assert_eq!(obs.events(), [WireRetirement::AlertUndelivered]);
        } else {
            let expected = [
                encode_frame(Command::Psh, 7, b"admitted").expect("payload"),
                encode_frame(Command::Alert, 0, b"invalid frame").expect("alert"),
            ]
            .concat();
            assert_eq!(bytes, expected);
            assert_eq!(obs.events(), []);
        }
    }
}

#[tokio::test(start_paused = true)]
async fn alert_write_is_bounded_when_no_data_batch_owns_the_wire() {
    let (wire, mut peer) = tokio::io::duplex(1);
    let (tx, rx) = mpsc::channel(1);
    let cancel = CancellationToken::new();
    let observer = RetirementRecorder::default();
    let input = std::future::ready(Err(InputFailure::missing_settings()));
    let result = tokio::time::timeout(BOUND, supervise(&cancel, input, wire, rx, None, &observer))
        .await
        .expect("terminal notification must not outlive its budget")
        .expect("no prior write fault")
        .expect_err("reported handshake violation");
    assert_eq!(result.kind(), io::ErrorKind::InvalidData);
    assert_eq!(observer.events(), [WireRetirement::AlertUndelivered]);
    assert!(tx.is_closed());
    let mut prefix = Vec::new();
    peer.read_to_end(&mut prefix)
        .await
        .expect("no detached writer");
    assert_eq!(prefix, [Command::Alert.as_u8()]);
}
