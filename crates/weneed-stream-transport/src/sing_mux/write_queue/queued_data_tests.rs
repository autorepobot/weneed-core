// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::super::driver::FramedSession;
use super::*;
use std::time::Duration;
use tokio::io::AsyncReadExt;

#[tokio::test]
async fn bounded_smux_data_keeps_control_and_stream_boundaries() {
    for version in [Framing::SmuxV1, Framing::SmuxV2] {
        let session = FramedSession::new(version, Some(5));
        let mut first = session.open().await.expect("first stream");
        let mut second = session.open().await.expect("second stream");
        first.write_all(b"abc").await.expect("short PSH");
        first
            .write_all(b"defghijkl")
            .await
            .expect("full PSH and suffix");
        first.write_all(b"mn").await.expect("partial PSH");
        second.write_all(b"p").await.expect("other owner");
        first.write_all(b"o").await.expect("return to first owner");
        session
            .output
            .reply(7, version.finish(7))
            .expect("control barrier");
        first.write_all(b"q").await.expect("after control");

        let expected = [
            version.open(1),
            version.open(3),
            version.data(1, b"abcde"),
            version.data(1, b"fghij"),
            version.data(1, b"klmn"),
            version.data(3, b"p"),
            version.data(1, b"o"),
            version.finish(7),
            version.data(1, b"q"),
        ]
        .concat();
        let (tx, mut rx) = tokio::io::duplex(3);
        let drive = session.output.run(tx);
        let check = async {
            let mut data = vec![0; expected.len()];
            rx.read_exact(&mut data).await.expect("short wire writes");
            assert_eq!(data, expected);
            first.flush().await.expect("flush reaches the peer");
            second.flush().await.expect("flush sibling");
        };
        tokio::time::timeout(Duration::from_secs(20), async {
            tokio::select! {
                result=drive=>panic!("writer exited early {result:?}"),
                ()=check=>{}
            }
        })
        .await
        .expect("both flushes make progress");
    }
}

#[tokio::test]
async fn native_or_metered_windows_keep_their_explicit_frame_boundaries() {
    for (framing, maximum) in [(Framing::SmuxV1, None), (Framing::Yamux, Some(64))] {
        let session = FramedSession::new(framing, maximum);
        let mut stream = session.open().await.expect("open");
        stream.write_all(b"abc").await.expect("first");
        stream.write_all(b"def").await.expect("second");
        let expected = [
            framing.open(1),
            framing.data(1, b"abc"),
            framing.data(1, b"def"),
        ]
        .concat();
        let (tx, mut rx) = tokio::io::duplex(128);
        let drive = session.output.run(tx);
        let check = async {
            stream.flush().await.expect("explicit flush");
            let mut data = vec![0; expected.len()];
            rx.read_exact(&mut data).await.expect("original frames");
            assert_eq!(data, expected);
        };
        tokio::time::timeout(Duration::from_secs(20), async {
            tokio::select! {
                result=drive=>panic!("writer exited early {result:?}"),
                ()=check=>{}
            }
        })
        .await
        .expect("both queued frames delivered");
    }
}

fn publish_data(
    queue: &WriteQueue,
    wait: &mut CapacityWait,
    owner: &WriteOwner,
    input: &[u8],
) -> Poll<io::Result<()>> {
    let mut cx = Context::from_waker(std::task::Waker::noop());
    queue.poll_data(&mut cx, wait, Framing::SmuxV1, 5, || Ok((owner, input)))
}

#[tokio::test]
async fn reset_and_flush_preserve_independent_owners_of_the_same_sid() {
    let queue = WriteQueue::new();
    let retired = WriteOwner::new(7);
    let current = WriteOwner::new(7);
    let mut wait = CapacityWait::default();
    for (owner, data) in [(&retired, b"a"), (&current, b"b")] {
        assert!(matches!(
            publish_data(&queue, &mut wait, owner, data),
            Poll::Ready(Ok(()))
        ));
    }
    let first = queue.flush(&current).expect("first marker");
    for data in [b"cd", b"ef"] {
        assert!(matches!(
            publish_data(&queue, &mut wait, &current, data),
            Poll::Ready(Ok(()))
        ));
    }
    retired.revoke();
    queue.discard(&retired);
    assert!(!queue.accepts_open(7));
    let last = queue.flush(&current).expect("last marker");
    let expected = [
        Framing::SmuxV1.data(7, b"b"),
        Framing::SmuxV1.data(7, b"cdef"),
    ]
    .concat();
    let (tx, mut rx) = tokio::io::duplex(2);
    let check = async {
        let mut received = vec![0; expected.len()];
        rx.read_exact(&mut received).await.expect("both frames");
        assert_eq!(received, expected);
        first.await.expect("first flush");
        last.await.expect("last flush");
    };
    tokio::time::timeout(Duration::from_secs(20), async {
        tokio::select! {
            result=queue.run(tx)=>panic!("writer quit {result:?}"),
            ()=check=>{}
        }
    })
    .await
    .expect("markers drain");
}

#[tokio::test]
async fn parked_fragment_does_not_mutate_the_tail_or_reserve_data() {
    let queue = WriteQueue::new();
    let mut wait = CapacityWait::default();
    let owner = WriteOwner::new(1);
    for _ in 1..WRITER_QUEUE_CAPACITY {
        queue
            .reply(3, Framing::SmuxV1.finish(3))
            .expect("control frames");
    }
    assert!(matches!(
        publish_data(&queue, &mut wait, &owner, b"a"),
        Poll::Ready(Ok(()))
    ));
    let mut cx = Context::from_waker(std::task::Waker::noop());
    let blocked = queue.poll_data(&mut cx, &mut wait, Framing::SmuxV1, 5, || {
        panic!("must not charge flow control before capacity")
    });
    assert!(blocked.is_pending());
    assert!(publish_data(&queue, &mut wait, &owner, b"b").is_pending());
    let (item, _) = tokio::time::timeout(Duration::from_secs(20), queue.next())
        .await
        .expect("dequeue ready")
        .expect("open writer");
    assert!(matches!(item, Write::Reply(..)));
    assert!(matches!(
        publish_data(&queue, &mut wait, &owner, b"xy"),
        Poll::Ready(Ok(()))
    ));
    let state = queue.state();
    assert_eq!(state.pending.len(), WRITER_QUEUE_CAPACITY - 1);
    let Some(Write::PartialPsh(_, tail)) = state.pending.back() else {
        panic!("missing PSH");
    };
    assert_eq!(tail.encoded(), &Framing::SmuxV1.data(1, b"axy")[..]);
}
