// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::*;

#[tokio::test]
async fn ownership_regression_padding_keeps_one_copy_after_interrupt() {
    let inner = weneed_platform_net::test_support::WriteFault::after(3, io::ErrorKind::Interrupted);
    let mut writer = SingMuxPaddingStream::new(inner);
    writer.write_all(b"first").await.expect("first");
    writer.write_all(b"!").await.expect("second");
    writer.flush().await.expect("drain");
    let mut reader = SingMuxPaddingStream::new(writer.inner.bytes.as_slice());
    let mut bytes = Vec::new();
    reader.read_to_end(&mut bytes).await.expect("payload");
    assert_eq!(bytes, b"first!");
}

#[tokio::test]
async fn cancelling_a_short_padded_write_never_credits_the_next_slice() {
    for vectored_first in [false, true] {
        tokio::time::timeout(Duration::from_secs(20), async {
            let (stream, peer) = tokio::io::duplex(1);
            let mut writer = SingMuxPaddingStream::new(stream);
            let mut reader = SingMuxPaddingStream::new(peer);
            let initial = b"previous";
            let parts = [
                io::IoSlice::new(&[]),
                io::IoSlice::new(&initial[..3]),
                io::IoSlice::new(&initial[3..]),
            ];
            let accepted = std::future::poll_fn(|cx| {
                let first = if vectored_first {
                    Pin::new(&mut writer).poll_write_vectored(cx, &parts)
                } else {
                    Pin::new(&mut writer).poll_write(cx, initial)
                };
                Poll::Ready(first)
            })
            .await;
            // Regardless of readiness the next call may present a new buffer.
            let offered = [io::IoSlice::new(b"!")];
            let next = async {
                let n = if vectored_first {
                    writer.write(b"!").await
                } else {
                    writer.write_vectored(&offered).await
                }
                .expect("second input");
                assert_eq!(n, 1, "previous completion was attributed to a new buffer");
                assert!(
                    matches!(accepted, Poll::Ready(Ok(8))),
                    "a partial wire frame must own its input"
                );
                writer.shutdown().await.expect("drain padding");
            };
            let drain = async {
                let mut bytes = Vec::new();
                reader.read_to_end(&mut bytes).await.expect("read frames");
                assert_eq!(bytes, b"previous!");
            };
            tokio::join!(next, drain);
        })
        .await
        .expect("padding driver must progress under one-byte pressure");
    }
}

#[tokio::test]
async fn empty_writes_do_not_consume_padding_frames() {
    let (stream, _peer) = tokio::io::duplex(4096);
    let mut io = SingMuxPaddingStream::new(stream);
    let before = io.writes_remaining;
    assert_eq!(io.write(&[]).await.expect("empty"), 0);
    assert_eq!(
        io.write_vectored(&[io::IoSlice::new(&[])])
            .await
            .expect("empty slices"),
        0
    );
    assert_eq!(io.writes_remaining, before);
    assert_eq!(io.write_frame, Vec::<u8>::new());
}
