// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! A dedicated H2 session owns its remaining time, independently of the
//! lifetime of any single call to `close_session`.
use super::*;
use crate::vless_raw_io::{RawReader, RawWriter};
use crate::vless_raw_state::{VlessRawFailure, VlessRawFailureKind, VlessRawPhase};
use std::future::poll_fn;
use std::pin::Pin;
use std::task::Poll;
use tokio::time::{advance, timeout};

const END_STREAM: &[u8] = &[0, 0, 0, 0, 1, 0, 0, 0, 1];
const GOAWAY: &[u8] = &[0, 0, 8, 7, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0];

async fn pending_once<F: Future>(mut future: Pin<&mut F>) {
    poll_fn(|cx| {
        assert!(
            future.as_mut().poll(cx).is_pending(),
            "expected a pending close"
        );
        Poll::Ready(())
    })
    .await;
}

async fn open(lease: Option<crate::PathLease>) -> (ClientIo, DuplexStream) {
    let (client, mut peer) = tokio::io::duplex(8192);
    let io = match lease {
        Some(lease) => RawIo::with_network_lease(RawIo::TestStream(client), lease),
        None => RawIo::TestStream(client),
    };
    let config = plan(false);
    let stream = config.outbounds()[0]
        .stream()
        .expect("stream")
        .legacy_http()
        .expect("H2");
    let (client, ()) = tokio::join!(ClientIo::open(io, true, stream), async {
        let mut preface = [0; 24];
        peer.read_exact(&mut preface).await.expect("client preface");
        assert_eq!(&preface, b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n");
        peer.write_all(&[0, 0, 0, 4, 0, 0, 0, 0, 0, 0, 0, 1, 1, 4, 0, 0, 0, 1, 0x88])
            .await
            .expect("SETTINGS and response HEADERS");
    });
    (client.expect("open dedicated client"), peer)
}

async fn finish_peer(peer: &mut DuplexStream) {
    peer.write_all(GOAWAY).await.expect("peer GOAWAY");
    peer.shutdown().await.expect("transport EOF");
}

struct Session {
    reader: RawReader,
    writer: RawWriter,
    peer: DuplexStream,
    facts: Arc<RawSessionFacts>,
    counters: Arc<RawCounters>,
}

impl Session {
    async fn start(lease: Option<crate::PathLease>) -> Self {
        timeout(Duration::from_secs(30), async {
            let (client, mut peer) = open(lease).await;
            let (response, wire) = reply(Tail::Withheld);
            let facts = Arc::new(RawSessionFacts::new());
            let counters = Arc::new(RawCounters::default());
            let io = OwnedRawIo::new(
                RawIo::LegacyH2(Box::new(client)),
                Arc::clone(&facts),
                &counters,
            )
            .expect("owned stream");
            let (_, encoder, _) = vmess_session(vmess_material()).into_parts();
            let (mut reader, mut writer) = split_vmess(
                io,
                encoder,
                response,
                Arc::clone(&facts),
                Arc::clone(&counters),
            );
            writer.finish_upload().await.expect("request end");
            let length = u8::try_from(wire.len()).expect("small response");
            peer.write_all(&[0, 0, length, 0, 0, 0, 0, 0, 1])
                .await
                .expect("nonfinal DATA");
            peer.write_all(&wire).await.expect("framed response");
            let mut buf = [0; 32];
            let n = reader.read(&mut buf).await.expect("verified prefix");
            assert_eq!(&buf[..n], b"reply");
            assert_eq!(reader.read(&mut buf).await.expect("protocol EOF"), 0);
            Self {
                reader,
                writer,
                peer,
                facts,
                counters,
            }
        })
        .await
        .expect("establish the session and verify the application response")
    }

    async fn interrupt(&mut self) {
        pending_once(std::pin::pin!(self.writer.close_session())).await;
        assert_eq!(self.counters.shutdowns.values().0, 0);
    }

    async fn close(&mut self) -> Result<(), io::ErrorKind> {
        let result = timeout(Duration::from_secs(30), self.writer.close_session())
            .await
            .expect("bounded close");
        assert_eq!(self.counters.shutdowns.values().0, 0);
        result.map_err(|error| error.kind())
    }

    async fn assert_sticky(&mut self, expected: io::ErrorKind) {
        let first = self
            .facts
            .snapshot()
            .first_failure
            .expect("recorded shutdown failure");
        advance(Duration::from_secs(10)).await;
        self.facts.cancellation.cancel();
        assert_eq!(self.close().await, Err(expected));
        assert_eq!(
            self.reader
                .read(&mut [0; 1])
                .await
                .expect_err("reader shares failure")
                .kind(),
            expected
        );
        assert_eq!(self.facts.snapshot().first_failure, Some(first));
    }
}

#[tokio::test(start_paused = true)]
async fn resumed_close_checks_the_absolute_deadline_before_ready_peer_frames() {
    for elapsed in [1, 5, 10] {
        let mut session = Session::start(None).await;
        session.interrupt().await;
        advance(Duration::from_secs(elapsed)).await;
        session.peer.write_all(END_STREAM).await.expect("HTTP end");
        finish_peer(&mut session.peer).await;
        if elapsed < 5 {
            assert_eq!(session.close().await, Ok(()));
            advance(Duration::from_secs(10)).await;
            assert_eq!(session.close().await, Ok(()));
            assert!(session.facts.snapshot().first_failure.is_none());
        } else {
            assert_eq!(session.close().await, Err(io::ErrorKind::TimedOut));
            let first = session.facts.snapshot().first_failure.expect("timeout");
            assert_eq!(first.phase, VlessRawPhase::Shutdown);
            assert_eq!(first.kind, VlessRawFailureKind::Io(io::ErrorKind::TimedOut));
            session.assert_sticky(io::ErrorKind::TimedOut).await;
        }
    }
}

#[tokio::test(start_paused = true)]
async fn http_end_does_not_restart_the_timer_for_goaway_and_eof() {
    let mut session = Session::start(None).await;
    session.interrupt().await;
    advance(Duration::from_secs(4)).await;
    session.peer.write_all(END_STREAM).await.expect("HTTP end");
    session.interrupt().await;
    advance(Duration::from_secs(2)).await;
    finish_peer(&mut session.peer).await;
    assert_eq!(session.close().await, Err(io::ErrorKind::TimedOut));
    session.assert_sticky(io::ErrorKind::TimedOut).await;
}

#[tokio::test(start_paused = true)]
async fn retained_close_rechecks_the_budget_and_wakes_for_a_silent_peer() {
    for late_frames in [true, false] {
        let mut session = Session::start(None).await;
        {
            let started = tokio::time::Instant::now();
            let mut close = std::pin::pin!(session.writer.close_session());
            pending_once(close.as_mut()).await;
            if late_frames {
                advance(Duration::from_secs(10)).await;
                session
                    .peer
                    .write_all(END_STREAM)
                    .await
                    .expect("late HTTP end");
                finish_peer(&mut session.peer).await;
            }
            let error = timeout(Duration::from_secs(30), close)
                .await
                .expect("timer wake")
                .expect_err("expired");
            assert_eq!(error.kind(), io::ErrorKind::TimedOut);
            // An outer watchdog can itself wake the inner future. Require
            // the dedicated timer to fire well before that virtual instant.
            if !late_frames {
                assert!(
                    (Duration::from_secs(5)..Duration::from_secs(20)).contains(&started.elapsed())
                );
            }
        }
        session.assert_sticky(io::ErrorKind::TimedOut).await;
    }
}

#[tokio::test(start_paused = true)]
async fn cancellation_wins_an_unobserved_timeout_but_cannot_erase_an_error() {
    let mut session = Session::start(None).await;
    session.interrupt().await;
    advance(Duration::from_secs(10)).await;
    session.facts.cancellation.cancel();
    assert_eq!(session.close().await, Ok(()));
    assert_eq!(session.close().await, Ok(()));
    assert!(session.facts.snapshot().first_failure.is_none());

    let mut session = Session::start(None).await;
    session.interrupt().await;
    session
        .peer
        .write_all(&[0, 0, 1, 0, 1, 0, 0, 0, 1, 7])
        .await
        .expect("trailing DATA");
    assert_eq!(session.close().await, Err(io::ErrorKind::InvalidData));
    session.assert_sticky(io::ErrorKind::InvalidData).await;

    let mut session = Session::start(None).await;
    session.interrupt().await;
    let prior = session.facts.fail(VlessRawFailure::new(
        VlessRawPhase::Read,
        VlessRawFailureKind::Io(io::ErrorKind::ConnectionReset),
    ));
    advance(Duration::from_secs(10)).await;
    assert_eq!(session.close().await, Err(io::ErrorKind::TimedOut));
    assert_eq!(session.facts.snapshot().first_failure, Some(prior));
}

#[tokio::test(start_paused = true)]
async fn path_revocation_remains_typed_when_the_deadline_is_also_ready() {
    let authority = crate::NetworkAuthority::from_snapshot(crate::NetworkSourceSnapshot {
        source_epoch: 1,
        accepted_sequence: 1,
        default_ipv4: Some(crate::PathId(1)),
        paths: vec![crate::NetworkPath::new(
            crate::PathId(1),
            Some(std::net::IpAddr::V4(Ipv4Addr::LOCALHOST)),
        )],
        resolver_view: 1,
    })
    .expect("test path");
    let candidate = authority.begin_candidate().expect("candidate");
    let lease = authority.commit_candidate(candidate).expect("lease");
    authority.publish_candidate(&lease).expect("publish");
    let mut session = Session::start(Some(lease)).await;
    session.interrupt().await;
    authority.stop();
    advance(Duration::from_secs(10)).await;
    assert_eq!(session.close().await, Err(io::ErrorKind::ConnectionAborted));
    let failure = session
        .facts
        .snapshot()
        .first_failure
        .expect("path cancellation");
    assert_eq!(failure.kind, VlessRawFailureKind::Cancelled);
    session
        .assert_sticky(io::ErrorKind::ConnectionAborted)
        .await;
}

#[tokio::test(start_paused = true)]
async fn driver_checks_its_own_limit_before_polling_late_goaway() {
    timeout(Duration::from_secs(30), async {
        let (mut client, mut peer) = open(None).await;
        client.shutdown().await.expect("request end");
        peer.write_all(END_STREAM).await.expect("HTTP end");
        let mut byte = [0; 1];
        pending_once(std::pin::pin!(client.read(&mut byte))).await;
        advance(Duration::from_secs(10)).await;
        finish_peer(&mut peer).await;
        assert_eq!(
            client.read(&mut byte).await.expect_err("late EOF").kind(),
            io::ErrorKind::TimedOut
        );
        assert_eq!(
            client.shutdown().await.expect_err("sticky timeout").kind(),
            io::ErrorKind::TimedOut
        );
    })
    .await
    .expect("driver retirement");
}
