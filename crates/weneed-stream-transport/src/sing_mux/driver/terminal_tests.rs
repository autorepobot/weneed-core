// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::*;
use std::future::poll_fn;
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::oneshot;

#[tokio::test]
async fn real_carrier_eof_drains_the_complete_frame_but_not_a_partial_header() {
    use crate::sing_mux::wire::{SMUX_MAX_FRAME_SIZE, STREAM_CHANNEL_CAPACITY};
    tokio::time::timeout(Duration::from_secs(20), async {
        for shared in [false, true] {
            let session = FramedSession::new(Framing::SmuxV1, None);
            let flow = session.incoming(Framing::SmuxV1, 5).expect("stream");
            let mut stream = FramedStream::new(Arc::clone(&session), Arc::clone(&flow));
            let _sibling = if shared {
                Some(session.incoming(Framing::SmuxV1, 7).expect("sibling"))
            } else {
                None
            };
            for _ in 0..STREAM_CHANNEL_CAPACITY {
                flow.receive(Inbound {
                    data: bytes::BytesMut::zeroed(SMUX_MAX_FRAME_SIZE),
                    ..Inbound::default()
                })
                .await
                .expect("fill window");
            }
            let (io, mut peer) = tokio::io::duplex(1024);
            let closed = Arc::new(AtomicBool::new(false));
            let driver = session.spawn(
                Box::new(io),
                Accept::Client,
                Arc::clone(&closed),
                CancellationToken::new(),
            );
            let payload = vec![0xa5; SMUX_MAX_FRAME_SIZE];
            peer.write_all(&Framing::SmuxV1.data(5, &payload))
                .await
                .expect("full tail");
            peer.write_all(&[1, 2, 1]).await.expect("partial header");
            peer.shutdown().await.expect("eof");
            driver.await.expect("join reader and writer");
            assert!(closed.load(Ordering::Acquire));
            assert!(!session.receive_timeout.recorded());
            let mut bytes = Vec::new();
            let err = stream
                .read_to_end(&mut bytes)
                .await
                .expect_err("carrier ended");
            assert_eq!(err.kind(), io::ErrorKind::ConnectionReset);
            let buffered = SMUX_MAX_FRAME_SIZE * STREAM_CHANNEL_CAPACITY;
            assert_eq!(bytes.len(), buffered + payload.len());
            assert!(bytes[..buffered].iter().all(|&v| v == 0));
            assert_eq!(&bytes[buffered..], payload);
        }
    })
    .await
    .expect("carrier teardown must not depend on application reads");
}

#[tokio::test]
async fn empty_smux_frames_before_carrier_eof_preserve_the_tail_and_sibling() {
    use crate::sing_mux::wire::{SMUX_MAX_FRAME_SIZE, STREAM_CHANNEL_CAPACITY};
    tokio::time::timeout(Duration::from_secs(30), async {
        let kind = Framing::SmuxV1;
        for shared in [true, false] {
            for (empty_push, fin) in [(false, true), (true, false), (true, true)] {
                let session = FramedSession::new(kind, None);
                let flow = session.incoming(kind, 5).expect("bulk");
                let mut stream = FramedStream::new(Arc::clone(&session), Arc::clone(&flow));
                let mut sibling = shared.then(|| {
                    let other = session.incoming(kind, 7).expect("sibling");
                    FramedStream::new(Arc::clone(&session), other)
                });
                for _ in 0..STREAM_CHANNEL_CAPACITY {
                    flow.receive(Inbound {
                        data: bytes::BytesMut::zeroed(SMUX_MAX_FRAME_SIZE),
                        ..Inbound::default()
                    })
                    .await
                    .expect("fill byte window");
                }
                let (io, mut peer) = tokio::io::duplex(1024);
                let closed = Arc::new(AtomicBool::new(false));
                let driver = session.spawn(
                    Box::new(io),
                    Accept::Client,
                    Arc::clone(&closed),
                    CancellationToken::new(),
                );
                let tail = vec![0xa5; SMUX_MAX_FRAME_SIZE];
                peer.write_all(&kind.data(5, &tail))
                    .await
                    .expect("complete tail");
                if empty_push {
                    peer.write_all(&kind.data(5, b""))
                        .await
                        .expect("empty push");
                }
                if fin {
                    peer.write_all(&kind.finish(5)).await.expect("ordered FIN");
                }
                if shared {
                    peer.write_all(&kind.data(7, b"ok"))
                        .await
                        .expect("sibling data");
                    peer.write_all(&kind.finish(7)).await.expect("sibling FIN");
                }
                peer.shutdown().await.expect("physical EOF");
                driver.await.expect("driver before consumption");
                assert!(closed.load(Ordering::Acquire));
                assert!(
                    !session.receive_timeout.recorded(),
                    "shared={shared}, fin={fin}, empty={empty_push}"
                );
                let mut data = Vec::new();
                let end = stream.read_to_end(&mut data).await;
                if fin {
                    assert_eq!(end.expect("logical FIN"), data.len());
                    assert_eq!(stream.read(&mut [0]).await.expect("repeat EOF"), 0);
                } else {
                    assert_eq!(
                        end.expect_err("a push cannot fabricate FIN").kind(),
                        io::ErrorKind::ConnectionReset
                    );
                }
                let full = SMUX_MAX_FRAME_SIZE * STREAM_CHANNEL_CAPACITY;
                assert_eq!(data.len(), full + tail.len());
                assert!(data[..full].iter().all(|b| *b == 0));
                assert_eq!(&data[full..], tail);
                if let Some(other) = &mut sibling {
                    let mut bytes = Vec::new();
                    other.read_to_end(&mut bytes).await.expect("sibling EOF");
                    assert_eq!(bytes, b"ok");
                }
            }
        }
    })
    .await
    .expect("empty frames must not stall the carrier");
}

#[tokio::test]
async fn parked_smux_tail_without_fin_does_not_abort_a_complete_sibling_reply() {
    use crate::sing_mux::frame_end::InputEnd;
    use crate::sing_mux::wire::{SMUX_MAX_FRAME_SIZE, STREAM_CHANNEL_CAPACITY};

    tokio::time::timeout(Duration::from_secs(20), async {
        let framing = Framing::SmuxV1;
        let session = FramedSession::new(framing, None);
        let blocked = session.incoming(framing, 5).expect("stalled stream");
        for _ in 0..STREAM_CHANNEL_CAPACITY {
            blocked
                .receive(Inbound {
                    data: bytes::BytesMut::zeroed(SMUX_MAX_FRAME_SIZE),
                    ..Inbound::default()
                })
                .await
                .expect("fill receive queue");
        }
        let mut stalled = FramedStream::new(Arc::clone(&session), blocked);
        let sibling = session.incoming(framing, 7).expect("live sibling");
        let mut reply = FramedStream::new(Arc::clone(&session), sibling);
        let (sender, _receiver) = mpsc::channel(2);
        let mut requests = Requests::new(sender, Duration::from_secs(20), None);
        let input = InputEnd::tracked();
        requests.input = input.clone();
        let activity = requests.activity.clone();
        let lease = activity.acquire().expect("reply in progress");
        let cancel = CancellationToken::new();
        let (io, mut peer) = tokio::io::duplex(1024);
        let mut driver = session.spawn(
            Box::new(io),
            Accept::Server(requests),
            Arc::new(AtomicBool::new(false)),
            cancel.clone(),
        );
        peer.write_all(&framing.data(5, b"x"))
            .await
            .expect("park tail");
        peer.write_all(&framing.finish(7))
            .await
            .expect("complete sibling");
        peer.shutdown().await.expect("carrier input EOF");
        tokio::select! {
            () = activity.wait_input_sealed() => {}
            outcome = &mut driver => panic!("carrier closed before reply: {outcome:?}"),
        }
        assert_eq!(input.failure(), Some(io::ErrorKind::UnexpectedEof));
        assert!(activity.acquire().is_none());
        assert!(!activity.retired());
        assert_eq!(reply.read(&mut [0]).await.expect("valid FIN"), 0);
        reply.write_all(b"delivered").await.expect("send reply");
        reply.flush().await.expect("flush reply");
        let expected = framing.data(7, b"delivered");
        let mut wire = vec![0; expected.len()];
        peer.read_exact(&mut wire).await.expect("receive reply");
        assert_eq!(wire, expected);
        let mut bytes = Vec::new();
        let end = stalled
            .read_to_end(&mut bytes)
            .await
            .expect_err("missing FIN");
        assert_eq!(end.kind(), io::ErrorKind::ConnectionReset);
        assert_eq!(bytes.pop(), Some(b'x'));
        assert_eq!(
            bytes,
            vec![0; SMUX_MAX_FRAME_SIZE * STREAM_CHANNEL_CAPACITY]
        );
        drop(lease);
        assert!(activity.retired());
        cancel.cancel();
        driver.await.expect("join driver");
    })
    .await
    .expect("a parked tail must not block a complete reply");
}

#[tokio::test]
async fn reset_retracts_only_unstarted_frames_and_never_a_new_owner() {
    tokio::time::timeout(Duration::from_secs(20), async {
        for started in [false, true] {
            let session = FramedSession::new(Framing::SmuxV1, None);
            let flow = session.incoming(Framing::SmuxV1, 5).expect("prior flow");
            let mut stream = FramedStream::new(Arc::clone(&session), Arc::clone(&flow));
            stream.write_all(b"prior").await.expect("admit prior data");
            let (mut writer, mut wire) = tokio::io::duplex(1);
            if !started {
                writer.write_u8(0).await.expect("full socket");
            }
            let drain = session.output.run(writer);
            tokio::pin!(drain);
            pending(drain.as_mut()).await;
            session.reset(5);
            let fresh = Arc::new(Flow::new(Framing::SmuxV1, 5));
            let mut next = FramedStream::new(Arc::clone(&session), Arc::clone(&fresh));
            next.write_all(b"new").await.expect("queue newer data");
            let receipt = fresh.begin_flush(&session.output).expect("new owner flush");
            session.output.discard(&flow.writes);
            let mut expected = if started {
                Framing::SmuxV1.data(5, b"prior").to_vec()
            } else {
                vec![0]
            };
            expected.extend_from_slice(&Framing::SmuxV1.data(5, b"new"));
            let mut bytes = vec![0; expected.len()];
            tokio::select! {
                result = &mut drain => panic!("unexpected writer exit {result:?}"),
                result = async {tokio::join!(wire.read_exact(&mut bytes), receipt)} => {
                    result.0.expect("read complete records");
                    result.1.expect("new generation receipt");
                }
            }
            assert_eq!(bytes, expected);
        }
    })
    .await
    .expect("bounded handoff");
}

async fn pending<T>(mut future: Pin<&mut impl Future<Output = T>>) {
    poll_fn(|cx| {
        assert!(future.as_mut().poll(cx).is_pending());
        Poll::Ready(())
    })
    .await;
}

struct FlushBarrier(oneshot::Receiver<()>);

impl AsyncWrite for FlushBarrier {
    fn poll_write(
        self: Pin<&mut Self>,
        _: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        Poll::Ready(Ok(bytes.len()))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0)
            .poll(cx)
            .map(|r| r.map_err(io::Error::other))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

#[tokio::test]
async fn queued_fin_keeps_its_stream_id_during_the_carrier_flush() {
    let session = FramedSession::new(Framing::SmuxV1, None);
    let old = session.incoming(Framing::SmuxV1, 5).expect("old stream");
    drop(FramedStream::new(Arc::clone(&session), old));
    let (release, held) = oneshot::channel();
    let writer = session.output.run(FlushBarrier(held));
    tokio::pin!(writer);
    pending(writer.as_mut()).await;
    assert!(!session.output.accepts_open(5), "FIN is still buffered");
    assert!(session.output.accepts_open(7), "unrelated SID was fenced");
    release.send(()).expect("complete physical flush");
    pending(writer.as_mut()).await;
    assert!(session.output.accepts_open(5));
}

#[tokio::test]
async fn reset_cancels_all_pending_flushes_for_the_discarded_generation() {
    let session = FramedSession::new(Framing::Yamux, None);
    let flow = session
        .incoming(Framing::Yamux, 5)
        .expect("incoming stream");
    let first = flow.begin_flush(&session.output).expect("first barrier");
    let mut stream = FramedStream::new(Arc::clone(&session), Arc::clone(&flow));
    stream.write_all(b"discarded").await.expect("admit DATA");
    let second = flow.begin_flush(&session.output).expect("second barrier");
    let sibling = session.incoming(Framing::Yamux, 7).expect("sibling");
    let live = sibling
        .begin_flush(&session.output)
        .expect("sibling barrier");
    session.reset(5);
    let writer = session.output.run(tokio::io::sink());
    tokio::pin!(writer);
    pending(writer.as_mut()).await;
    assert!(first.await.is_err());
    assert!(second.await.is_err(), "discarded data was reported flushed");
    live.await.expect("sibling receipt");
}

#[tokio::test]
async fn late_physical_flush_cannot_reverse_a_reported_reset() {
    for observe_before_release in [true, false] {
        let session = FramedSession::new(Framing::Yamux, None);
        let flow = session
            .incoming(Framing::Yamux, 5)
            .expect("incoming stream");
        let mut stream = FramedStream::new(Arc::clone(&session), flow);
        stream.write_all(b"payload").await.expect("write data");
        {
            let receipt = stream.flush();
            tokio::pin!(receipt);
            pending(receipt.as_mut()).await;
        }
        let (release, held) = oneshot::channel();
        let writer = session.output.run(FlushBarrier(held));
        tokio::pin!(writer);
        pending(writer.as_mut()).await;
        session.reset(5);
        if observe_before_release {
            assert_eq!(
                stream.flush().await.expect_err("reset").kind(),
                io::ErrorKind::ConnectionReset
            );
        }
        release.send(()).expect("release flush");
        pending(writer.as_mut()).await;
        assert_eq!(
            stream.flush().await.expect_err("late receipt").kind(),
            io::ErrorKind::ConnectionReset
        );
        assert_eq!(
            stream.shutdown().await.expect_err("late shutdown").kind(),
            io::ErrorKind::ConnectionReset
        );
    }
}

#[tokio::test]
async fn stream_id_is_not_reassigned_while_the_old_fin_is_on_the_wire() {
    tokio::time::timeout(Duration::from_secs(20), async {
        let session = FramedSession::new(Framing::SmuxV1, None);
        let flow = session
            .incoming(Framing::SmuxV1, 5)
            .expect("old generation");
        let mut old = FramedStream::new(Arc::clone(&session), flow);
        old.write_all(b"prior").await.expect("old data");
        drop(old);
        let (writer, mut wire) = tokio::io::duplex(1);
        let drain = session.output.run(writer);
        tokio::pin!(drain);
        pending(drain.as_mut()).await;
        let (tx, mut rx) = mpsc::channel(2);
        let mut accept = Accept::RawV1(tx);
        let mut ingress = Ingress::default();
        let syn = || Inbound {
            sid: 5,
            syn: true,
            ..Inbound::default()
        };
        accept
            .dispatch(&session, &mut ingress, Framing::SmuxV1, syn())
            .await
            .expect("handle reuse");
        assert!(
            matches!(rx.try_recv(), Err(mpsc::error::TryRecvError::Empty)),
            "a new stream would receive an older generation's DATA or FIN"
        );
        let expected = [
            Framing::SmuxV1.data(5, b"prior"),
            Framing::SmuxV1.finish(5),
            Framing::SmuxV1.reject(5),
        ]
        .concat();
        let mut bytes = vec![0; expected.len()];
        tokio::select! {
            end = &mut drain => panic!("writer ended: {end:?}"),
            result = wire.read_exact(&mut bytes) => { result.expect("old frame boundary"); }
        }
        assert_eq!(bytes, expected);
        pending(drain.as_mut()).await;
        accept
            .dispatch(&session, &mut ingress, Framing::SmuxV1, syn())
            .await
            .expect("safe reuse");
        let _live = rx
            .try_recv()
            .expect("slot reusable after physical completion");
    })
    .await
    .expect("bounded writer");
}
