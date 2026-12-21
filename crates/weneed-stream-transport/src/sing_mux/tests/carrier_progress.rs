// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Full-duplex driver checks with finite carriers and explicit progress barriers.
use super::super::driver::{Accept, FramedSession};
use super::super::frames::Framing;
use super::super::wire::{
    ACCEPT_QUEUE_CAPACITY, SMUX_CMD_FIN, SMUX_MAX_FRAME_SIZE, STREAM_CHANNEL_CAPACITY,
    WRITER_QUEUE_CAPACITY, YAMUX_FLAG_RST, YAMUX_TYPE_PING,
};
use super::super::write_queue::WriteOwner;
use super::*;
use bytes::BufMut;
use tokio::io::DuplexStream;

const BOUND: Duration = Duration::from_secs(20);

fn drive(
    session: &Arc<FramedSession>,
    io: DuplexStream,
    cancel: &CancellationToken,
) -> JoinHandle<()> {
    session.spawn(
        Box::new(io),
        Accept::Client,
        Arc::new(AtomicBool::new(false)),
        cancel.clone(),
    )
}

async fn loaded_session() -> (Arc<FramedSession>, super::super::smux_yamux::FramedStream) {
    let session = FramedSession::new(Framing::Yamux, None);
    let mut stream = session.open().await.expect("stream");
    // A peer can send distinct PINGs before its blocked DATA. A response
    // must not wait for the other side to drain its socket first.
    for value in [7_u32, 13] {
        let mut ping = BytesMut::new();
        ping.put_slice(&[0, YAMUX_TYPE_PING, 0, 1]);
        ping.put_u32(0);
        ping.put_u32(value);
        session
            .output
            .enqueue(|| Ok(Some((WriteOwner::new(0), ping.clone().freeze()))))
            .await
            .expect("PING");
    }
    for _ in 3..WRITER_QUEUE_CAPACITY {
        stream.write_all(b"x").await.expect("fill both queues");
    }
    for sid in [3, 5, 7, 9, 11, 13] {
        session
            .output
            .finish(&WriteOwner::new(sid), Framing::Yamux.finish(sid))
            .expect("queue terminal");
    }
    (session, stream)
}

#[tokio::test]
async fn carrier_progress_two_full_queues_continue_reading_after_pings() {
    tokio::time::timeout(BOUND, async {
        let (a, mut sa) = loaded_session().await;
        let (b, mut sb) = loaded_session().await;
        let (client, server) = tokio::io::duplex(YAMUX_HEADER_LEN);
        let cancel = CancellationToken::new();
        let left = drive(&a, client, &cancel);
        let right = drive(&b, server, &cancel);
        let mut buf_a = vec![0; WRITER_QUEUE_CAPACITY - 3];
        let mut buf_b = buf_a.clone();
        tokio::try_join!(sa.read_exact(&mut buf_a), sb.read_exact(&mut buf_b))
            .expect("drain both directions");
        assert_eq!(buf_a, vec![b'x'; WRITER_QUEUE_CAPACITY - 3]);
        assert_eq!(buf_b, buf_a);
        cancel.cancel();
        left.await.expect("left owner");
        right.await.expect("right owner");
    })
    .await
    .expect("two saturated writers must never pin both physical readers");
}

#[tokio::test]
async fn carrier_progress_smux_burst_retains_data_while_a_sibling_advances() {
    tokio::time::timeout(BOUND, async {
        let kind = Framing::SmuxV1;
        let session = FramedSession::new(kind, None);
        let mut bulk = session.open().await.expect("bulk stream");
        let mut other = session.open().await.expect("interactive stream");
        let (io, mut peer) = tokio::io::duplex(64 * 1024);
        let cancel = CancellationToken::new();
        let owner = drive(&session, io, &cancel);
        let mut opens = [0; 2 * SMUX_HEADER_LEN];
        peer.read_exact(&mut opens)
            .await
            .expect("stream registrations");
        let block = vec![7; SMUX_MAX_FRAME_SIZE];
        for _ in 0..STREAM_CHANNEL_CAPACITY {
            peer.write_all(&kind.data(1, &block))
                .await
                .expect("fill bulk");
        }
        peer.write_all(&kind.data(1, b"tail"))
            .await
            .expect("blocked frame");
        peer.write_all(&kind.data(3, b"a"))
            .await
            .expect("sibling frame");
        assert_eq!(other.read_u8().await.expect("sibling progress"), b'a');

        // Resuming the consumer must not cancel a partial next wire read.
        let command = kind.data(3, b"second");
        peer.write_all(&command[..4]).await.expect("split header");
        let mut buf = vec![0; block.len()];
        for _ in 0..STREAM_CHANNEL_CAPACITY {
            bulk.read_exact(&mut buf).await.expect("resume bulk");
            assert_eq!(buf, block);
        }
        let mut tail = [0; 4];
        bulk.read_exact(&mut tail).await.expect("buffered frame");
        assert_eq!(tail, *b"tail");
        peer.write_all(&command[4..])
            .await
            .expect("complete header");
        peer.write_all(&kind.finish(1)).await.expect("bulk EOF");
        let mut second = [0; 6];
        other
            .read_exact(&mut second)
            .await
            .expect("resumed decoder");
        assert_eq!(second, *b"second");
        assert_eq!(bulk.read(&mut buf).await.expect("bulk ended"), 0);
        cancel.cancel();
        owner.await.expect("carrier owner");
    })
    .await
    .expect("interleaved consumer progress");
}

#[tokio::test]
async fn carrier_progress_slow_or_over_window_stream_cannot_block_siblings() {
    for kind in [Framing::SmuxV1, Framing::Yamux, Framing::SmuxV2] {
        tokio::time::timeout(BOUND, async {
            let session = FramedSession::new(kind, None);
            let mut slow = session.open().await.expect("slow");
            let mut sibling = session.open().await.expect("active");
            let (io, mut peer) = tokio::io::duplex(64 * 1024);
            let cancel = CancellationToken::new();
            let owner = drive(&session, io, &cancel);
            let mut reply = vec![0; 2 * kind.open(1).len()];
            peer.read_exact(&mut reply).await.expect("initial SYNs");
            let frames = if kind == Framing::SmuxV1 {
                STREAM_CHANNEL_CAPACITY
            } else {
                YAMUX_INITIAL_WINDOW as usize / SMUX_MAX_FRAME_SIZE
            };
            let block = kind.data(1, &vec![42; SMUX_MAX_FRAME_SIZE]);
            for _ in 0..frames {
                peer.write_all(&block).await.expect("bounded queued data");
            }
            peer.write_all(&kind.data(1, b"!"))
                .await
                .expect("past limit");
            if kind == Framing::SmuxV1 {
                // The first overflow frame can wait alongside its siblings.
                // A second frame on the same stalled stream forces settlement.
                peer.write_all(&kind.data(1, b"?"))
                    .await
                    .expect("sustained stall");
            }
            peer.write_all(&kind.data(3, b"ok")).await.expect("sibling");
            let mut bytes = [0; 2];
            sibling
                .read_exact(&mut bytes)
                .await
                .expect("sibling must progress");
            assert_eq!(&bytes, b"ok");
            assert_eq!(
                slow.read_u8()
                    .await
                    .expect_err("explicit local failure")
                    .kind(),
                io::ErrorKind::ConnectionReset
            );
            if kind == Framing::Yamux {
                assert_eq!(
                    peer.read_u32().await.expect("type and flags"),
                    u32::from(YAMUX_FLAG_RST)
                );
                assert_eq!(peer.read_u32().await.expect("id"), 1);
                assert_eq!(peer.read_u32().await.expect("length"), 0);
            } else {
                let mut fin = [0; SMUX_HEADER_LEN];
                peer.read_exact(&mut fin).await.expect("close smux");
                assert_eq!(fin.as_slice(), kind.finish(1).as_ref());
            }
            cancel.cancel();
            owner.await.expect("owner");
        })
        .await
        .unwrap_or_else(|_| panic!("stalled sibling on {kind:?}"));
    }
}

#[tokio::test]
async fn carrier_progress_incomplete_requests_have_bounded_admission() {
    tokio::time::timeout(BOUND, async {
        let (mut peer, io) = tokio::io::duplex(32 * 1024);
        peer.write_all(&[SESSION_VERSION_1, SingMuxProtocol::Smux as u8, 0])
            .await
            .expect("header");
        let session = SingMuxServerSession::accept_connection(io, false, CancellationToken::new())
            .await
            .expect("session");
        let last = u32::try_from(ACCEPT_QUEUE_CAPACITY * 2 + 1).expect("capacity fits");
        for id in (1..=last).step_by(2) {
            peer.write_all(&Framing::SmuxV1.open(id))
                .await
                .expect("SYN");
        }
        let mut frame = [0; SMUX_HEADER_LEN];
        peer.read_exact(&mut frame)
            .await
            .expect("reject unadmitted request");
        assert_eq!(frame[1], SMUX_CMD_FIN);
        assert_eq!(frame.as_slice(), Framing::SmuxV1.finish(last).as_ref());
        session.close();
    })
    .await
    .expect("incomplete handshakes must not occupy unbounded workers");
}

#[tokio::test]
async fn carrier_progress_saturated_server_declines_open_and_keeps_reading() {
    use super::super::admission::Requests;
    tokio::time::timeout(BOUND, async {
        for kind in [Framing::SmuxV1, Framing::Yamux] {
            let session = FramedSession::new(kind, None);
            let mut stream = session.open().await.expect("live");
            for _ in 1..WRITER_QUEUE_CAPACITY {
                stream.write_all(b"x").await.expect("queue");
            }
            for id in [31, 33, 35] {
                session
                    .output
                    .finish(&WriteOwner::new(id), kind.finish(id))
                    .expect("FIN");
            }
            // The writer can remove at most one frame before we start
            // reading. The queue stays full even when it runs first.
            let (io, mut peer) = tokio::io::duplex(1);
            let cancel = CancellationToken::new();
            let (tx, mut rx) = mpsc::channel(2);
            let owner = session.spawn(
                Box::new(io),
                Accept::Server(Requests::new(tx, BOUND, None)),
                Arc::new(AtomicBool::new(false)),
                cancel.clone(),
            );
            peer.write_all(&kind.open(5)).await.expect("new stream");
            peer.write_all(&kind.data(1, b"a"))
                .await
                .expect("live data");
            assert_eq!(stream.read_u8().await.expect("live progress"), b'a');
            assert!(matches!(
                rx.try_recv(),
                Err(mpsc::error::TryRecvError::Empty)
            ));
            let queued = kind.open(1).len()
                + (WRITER_QUEUE_CAPACITY - 1) * kind.data(1, b"x").len()
                + 3 * kind.finish(31).len();
            let mut prior = vec![0; queued];
            peer.read_exact(&mut prior).await.expect("earlier frames");
            let mut rejected = vec![0; kind.reject(5).len()];
            peer.read_exact(&mut rejected)
                .await
                .expect("reject congested SYN");
            assert_eq!(rejected.as_slice(), kind.reject(5).as_ref());
            cancel.cancel();
            owner.await.expect("owner");
        }
    })
    .await
    .expect("a pending admission may not stall another stream");
}

#[tokio::test]
async fn carrier_progress_response_reserve_cannot_grow_without_bound() {
    use super::super::frames::pong;
    use super::super::write_queue::WriteQueue;
    let queue = WriteQueue::new();
    for n in 0..WRITER_QUEUE_CAPACITY {
        queue
            .reply(0, pong(u32::try_from(n).expect("ping number")))
            .expect("reserved reply");
    }
    let result = queue.reply(0, pong(0));
    assert_eq!(
        result.expect_err("bounded reply space").kind(),
        io::ErrorKind::ConnectionAborted
    );
}

#[tokio::test]
async fn carrier_progress_keeps_distinct_ping_payloads_in_order() {
    tokio::time::timeout(BOUND, async {
        let session = FramedSession::new(Framing::Yamux, None);
        let (io, mut peer) = tokio::io::duplex(1024);
        let cancel = CancellationToken::new();
        let owner = drive(&session, io, &cancel);
        for value in [0, 1, 1, 0xabcd_1234, u32::MAX] {
            peer.write_all(&[0, 2, 0, 1, 0, 0, 0, 0])
                .await
                .expect("ping");
            peer.write_u32(value).await.expect("opaque value");
        }
        for value in [0, 1, 1, 0xabcd_1234, u32::MAX] {
            assert_eq!(peer.read_u64().await.expect("pong"), 0x0002_0002_0000_0000);
            assert_eq!(peer.read_u32().await.expect("matching opaque value"), value);
        }
        cancel.cancel();
        owner.await.expect("owner");
    })
    .await
    .expect("every ping needs its own response");
}
