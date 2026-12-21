// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::super::frames::{Framing, acknowledge};
use super::super::wire::WRITER_QUEUE_CAPACITY;
use super::super::write_queue::{WriteOwner, WriteQueue};
use super::*;

#[tokio::test]
async fn ownership_regression_reset_cannot_confirm_discarded_bytes() {
    use super::super::{driver::FramedSession, flow::Flow, smux_yamux::FramedStream};
    for shutdown in [false, true] {
        let session = FramedSession::new(Framing::Yamux, None);
        let flow = Arc::new(Flow::new(Framing::Yamux, 1));
        let mut stream = FramedStream::new(Arc::clone(&session), Arc::clone(&flow));
        stream.write_all(b"pending").await.expect("queue data");
        let end = async {
            if shutdown {
                stream.shutdown().await
            } else {
                stream.flush().await
            }
        };
        tokio::pin!(end);
        std::future::poll_fn(|cx| {
            assert!(end.as_mut().poll(cx).is_pending());
            Poll::Ready(())
        })
        .await;
        flow.reset();
        session.output.discard(&flow.writes);
        let drain = session.output.run(tokio::io::sink());
        tokio::pin!(drain);
        std::future::poll_fn(|cx| {
            assert!(drain.as_mut().poll(cx).is_pending());
            Poll::Ready(())
        })
        .await;
        let result = tokio::time::timeout(Duration::from_secs(20), end)
            .await
            .expect("reset wakes flush");
        assert_eq!(
            result.expect_err("discarded payload").kind(),
            io::ErrorKind::ConnectionReset
        );
    }
}

#[tokio::test]
async fn full_writer_preserves_feedback_fin_and_a_waiting_ack() {
    tokio::time::timeout(Duration::from_secs(20), async {
        for (kind, expected) in [(Framing::SmuxV2, 35), (Framing::Yamux, 49)] {
            let queue = WriteQueue::new();
            let owner = WriteOwner::new(1);
            let mut want = Vec::new();
            for _ in 0..WRITER_QUEUE_CAPACITY {
                let data = kind.data(1, b"test");
                want.extend_from_slice(&data);
                queue
                    .enqueue(|| Ok(Some((owner.clone(), data.clone()))))
                    .await
                    .expect("queue data");
            }
            let ack = queue.enqueue(|| Ok(Some((WriteOwner::new(3), acknowledge(3)))));
            tokio::pin!(ack);
            std::future::poll_fn(|cx| {
                assert!(
                    ack.as_mut().poll(cx).is_pending(),
                    "ACK must wait for capacity"
                );
                Poll::Ready(())
            })
            .await;
            queue.credit(kind, &owner, 14).expect("return credit");
            queue.credit(kind, &owner, 35).expect("combine report");
            queue
                .finish(&owner, kind.finish(1))
                .expect("FIN under pressure");
            let flush = queue.flush(&owner).expect("flush under pressure");
            want.extend_from_slice(&kind.update(1, expected));
            want.extend_from_slice(&kind.finish(1));
            want.extend_from_slice(&acknowledge(3));
            let (io, mut peer) = tokio::io::duplex(16);
            let receive = async {
                let mut got = vec![0; want.len()];
                peer.read_exact(&mut got).await.expect("drain writer");
                assert_eq!(got, want);
            };
            tokio::select! {
                result = queue.run(io) => panic!("writer exited early: {result:?}"),
                () = async {
                    let ((), ack_result, flush_result) = tokio::join!(receive, ack, flush);
                    ack_result.expect("ACK committed");
                    flush_result.expect("flushed FIN");
                } => {}
            }
        }
    })
    .await
    .expect("full writer must progress without an application retry");
}

#[tokio::test]
async fn closing_a_full_queue_wakes_waiters_and_fails_pending_flush() {
    let queue = WriteQueue::new();
    let owner = WriteOwner::new(1);
    for _ in 0..WRITER_QUEUE_CAPACITY {
        queue
            .enqueue(|| Ok(Some((owner.clone(), Bytes::from_static(b"full")))))
            .await
            .expect("fill");
    }
    let wait = queue.enqueue(|| Ok(Some((WriteOwner::new(3), acknowledge(3)))));
    tokio::pin!(wait);
    std::future::poll_fn(|cx| {
        assert!(wait.as_mut().poll(cx).is_pending());
        Poll::Ready(())
    })
    .await;
    let flush = queue.flush(&owner).expect("enqueue flush");
    queue.close();
    assert!(flush.await.is_err());
    assert_eq!(
        wait.await.expect_err("closed writer").kind(),
        io::ErrorKind::BrokenPipe
    );
}
