// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::*;
use std::future::poll_fn;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::oneshot;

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
