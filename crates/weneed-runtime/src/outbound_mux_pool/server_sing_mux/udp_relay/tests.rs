// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::*;
use tokio::io::AsyncReadExt;

mod fixtures;
use fixtures::{Event, LIMIT, Session, destination};

#[tokio::test]
async fn connected_eof_preserves_the_queue_and_finishes_exactly_once() {
    tokio::time::timeout(LIMIT, async {
        let mut fixture = Session::start(1024);
        fixture.send(b"first").await;
        fixture.next(Event::Started).await;
        fixture.send(&[]).await;
        fixture.send(b"last").await;
        fixture.eof().await;
        fixture.release.cancel();
        fixture.next(Event::Sent(b"first".to_vec())).await;
        for payload in [b"".as_slice(), b"last"] {
            fixture.next(Event::Started).await;
            fixture.next(Event::Sent(payload.to_vec())).await;
        }
        fixture.next(Event::Finishing).await;
        fixture.finish.cancel();
        fixture.next(Event::Done).await;
        fixture.join().await;
    })
    .await
    .expect("connected upload did not finish");
}

#[tokio::test]
async fn a_stalled_reply_cannot_hide_request_eof_or_hold_the_writer() {
    tokio::time::timeout(LIMIT, async {
        let mut fixture = Session::start(1);
        fixture
            .replies
            .send(b"reply".to_vec())
            .await
            .expect("provide reply");
        fixture.peer.read_u8().await.expect("partial downlink");
        fixture.eof().await;
        fixture.next(Event::Finishing).await;
        fixture.finish.cancel();
        fixture.next(Event::Done).await;
        fixture.join().await;
    })
    .await
    .expect("request EOF was hidden by a partial reply");
}

#[tokio::test]
async fn a_live_fixed_stream_cannot_hold_an_idle_or_unbounded_blocked_send() {
    tokio::time::timeout(LIMIT, async {
        let check = |idle| async move {
            let mut fixture = Session::with_idle(64, idle);
            fixture.send(b"pending").await;
            fixture.next(Event::Started).await;
            fixture.join().await;
        };
        tokio::join!(check(Some(Duration::from_secs(1))), check(None));
    })
    .await
    .expect("fixed destination stopped polling its deadline");
}

#[tokio::test]
async fn a_stalled_physical_reply_cannot_pin_an_unlimited_fixed_session() {
    tokio::time::timeout(LIMIT, async {
        let mut fixture = Session::start(1);
        fixture
            .replies
            .send(b"response".to_vec())
            .await
            .expect("inject reply");
        fixture
            .peer
            .read_u8()
            .await
            .expect("physical write started");
        fixture.join().await;
    })
    .await
    .expect("blocked response never retired");
}

async fn stall(cancel: bool, finish: bool) {
    let mut fixture = Session::start(1024);
    fixture.send(b"in flight").await;
    fixture.next(Event::Started).await;
    if finish {
        fixture.release.cancel();
        fixture.next(Event::Sent(b"in flight".to_vec())).await;
        fixture.eof().await;
        fixture.next(Event::Finishing).await;
    }
    if cancel {
        fixture.stop.cancel();
    } else if !finish {
        fixture.eof().await;
    }
    fixture.join().await;
}

#[tokio::test]
async fn cancellation_and_eof_bound_pending_sends_and_terminal_work() {
    tokio::time::timeout(LIMIT, async {
        tokio::join!(
            stall(true, false),
            stall(true, true),
            stall(false, false),
            stall(false, true)
        );
    })
    .await
    .expect("substream held after terminal deadline");
}

#[tokio::test]
async fn splitting_a_live_codec_preserves_buffered_packets_and_reply_framing() {
    tokio::time::timeout(LIMIT, async {
        for addressed in [false, true] {
            let (left, right) = tokio::io::duplex(256);
            let dest = destination();
            let mut server = SingMuxUdpStream::new(left, addressed, dest.clone());
            let mut client = SingMuxUdpStream::new(right, addressed, dest.clone());
            for packet in [b"first".as_slice(), b"second"] {
                client.send_packet(&dest, packet).await.expect("request");
            }
            assert_eq!(
                server.recv_packet().await.expect("read request"),
                Some((dest.clone(), b"first".to_vec()))
            );
            let (mut rx, mut tx) = server.into_split();
            assert_eq!(
                rx.recv_packet().await.expect("buffered request"),
                Some((dest.clone(), b"second".to_vec()))
            );
            tx.send_packet(&dest, &[])
                .await
                .expect("zero-byte response");
            assert_eq!(
                client.recv_packet().await.expect("read response"),
                Some((dest, Vec::new()))
            );
        }
    })
    .await
    .expect("split packet codec stalled");
}
