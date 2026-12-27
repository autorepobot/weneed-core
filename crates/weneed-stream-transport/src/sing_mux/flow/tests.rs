// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::*;
use std::future::poll_fn;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::oneshot;

#[test]
fn only_physical_eof_seals_credit_and_wakes_an_already_waiting_reply() {
    use std::sync::atomic::{AtomicBool, Ordering};
    struct Event(AtomicBool);
    impl std::task::Wake for Event {
        fn wake(self: Arc<Self>) {
            self.0.store(true, Ordering::Release);
        }
    }
    for kind in [Framing::Yamux, Framing::SmuxV2] {
        let output = WriteQueue::new();
        let flow = Flow::new(kind, 1);
        {
            let mut state = flow.state();
            state.remote_fin = true;
            let available = state.outbound.available();
            state.outbound.charge(available);
        }
        let event = Arc::new(Event(AtomicBool::new(false)));
        let waker = Waker::from(Arc::clone(&event));
        let mut cx = Context::from_waker(&waker);
        let mut capacity = CapacityWait::default();
        assert!(
            flow.poll_write(&mut cx, &output, &mut capacity, 32, b"x")
                .is_pending()
        );
        let end = InputEnd::tracked();
        flow.end_carrier_input(&end);
        assert!(event.0.load(Ordering::Acquire));
        assert!(end.failure().is_none());
        assert!(
            matches!(flow.poll_write(&mut cx,&output,&mut capacity,32,b"x"),
            Poll::Ready(Err(error)) if error.kind()==io::ErrorKind::BrokenPipe)
        );
        assert_eq!(end.failure(), Some(io::ErrorKind::UnexpectedEof));
    }
}

#[test]
fn a_broken_request_does_not_discard_the_remaining_credit_of_its_sibling() {
    let end = InputEnd::tracked();
    let live = Flow::new(Framing::Yamux, 3);
    let done = Flow::new(Framing::Yamux, 5);
    {
        let mut state = done.state();
        state.remote_fin = true;
        state.outbound = Window::Yamux(1);
    }
    done.end_carrier_input(&end);
    let output = WriteQueue::new();
    let mut capacity = CapacityWait::default();
    let mut cx = Context::from_waker(Waker::noop());
    assert!(matches!(
        done.poll_write(&mut cx, &output, &mut capacity, 1, b"z"),
        Poll::Ready(Ok(1))
    ));
    done.send_fin(&output)
        .expect("FIN needs no additional credit");
    assert!(end.failure().is_none());
    live.end_carrier_input(&end);
    assert_eq!(
        live.check_write().expect_err("missing request FIN").kind(),
        io::ErrorKind::ConnectionReset
    );
    assert_eq!(end.failure(), Some(io::ErrorKind::UnexpectedEof));
    done.check_write().expect("no sibling reset");
}

#[test]
fn many_tiny_frames_preserve_fifo_without_exhausting_descriptors() {
    let mut buffer = ReceiveBuffer::default();
    let payload: Vec<u8> = (0_u8..=255)
        .cycle()
        .take(STREAM_CHANNEL_CAPACITY * 11)
        .collect();
    for byte in &payload {
        buffer.push(BytesMut::from(std::slice::from_ref(byte)));
        assert!(buffer.frames.len() <= STREAM_CHANNEL_CAPACITY);
    }
    assert_eq!(buffer.bytes, payload.len());
    let mut seen = Vec::new();
    let mut part = [0; 17];
    while let Some(count) = buffer.read(&mut ReadBuf::new(&mut part)) {
        assert!(count > 0);
        seen.extend_from_slice(&part[..count]);
        assert_eq!(buffer.bytes, payload.len() - seen.len());
    }
    assert_eq!(seen, payload);
    assert!(buffer.frames.is_empty());
}

#[tokio::test]
async fn a_parked_producer_wakes_on_space_or_retirement() {
    tokio::time::timeout(Duration::from_secs(20), async {
        for retire in [false, true] {
            let flow = Arc::new(Flow::new(Framing::SmuxV1, 1));
            for _ in 0..STREAM_CHANNEL_CAPACITY {
                flow.receive(Inbound {
                    data: BytesMut::zeroed(SMUX_MAX_FRAME_SIZE),
                    ..Inbound::default()
                })
                .await
                .expect("fill the byte window");
            }
            assert_eq!(flow.state().inbound.bytes, MAX_BUFFERED);
            let (pending, parked) = oneshot::channel();
            let producer = Arc::clone(&flow);
            let task = tokio::spawn(async move {
                let next = producer.receive(Inbound {
                    data: BytesMut::from(&b"!"[..]),
                    ..Inbound::default()
                });
                tokio::pin!(next);
                poll_fn(|cx| {
                    assert!(next.as_mut().poll(cx).is_pending());
                    Poll::Ready(())
                })
                .await;
                pending.send(()).expect("signal backpressure");
                next.await.expect("finish delivery");
            });
            parked.await.expect("parked producer");
            if retire {
                flow.stop(io::ErrorKind::BrokenPipe);
            } else {
                let mut byte = [1];
                poll_fn(|cx| flow.poll_read(cx, &mut ReadBuf::new(&mut byte)))
                    .await
                    .expect("release one byte");
                assert_eq!(byte, [0]);
            }
            task.await.expect("writer task");
            let state = flow.state();
            assert!(state.producer.is_none());
            assert_eq!(state.inbound.bytes, MAX_BUFFERED);
            assert_eq!(
                state.inbound.frames.back().and_then(|b| b.last()).copied(),
                Some(if retire { 0 } else { b'!' })
            );
        }
    })
    .await
    .expect("one byte or retirement must be sufficient to wake a full receiver");
}

#[test]
fn smux_acknowledgments_cross_the_wrapping_counter_once() {
    let mut window = Window::Smux {
        sent: u32::MAX - 1,
        acknowledged: u32::MAX - 3,
        advertised: 8,
    };
    window.charge(4);
    assert_eq!(window.available(), 2);
    for _ in 0..2 {
        window
            .grant(Credit::Smux {
                consumed: 1,
                window: 8,
            })
            .expect("wrapped credit");
        assert_eq!(window.available(), 7);
    }
    for invalid in [3, u32::MAX] {
        let result = window.grant(Credit::Smux {
            consumed: invalid,
            window: 8,
        });
        assert_eq!(
            result.expect_err("unearned or regressing credit").kind(),
            io::ErrorKind::InvalidData
        );
        assert_eq!(window.available(), 7);
    }
}
