// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::{BoxedApiIo, replay_prefix};
use std::io::{self, IoSlice};
use std::pin::Pin;
use std::task::{Context, Poll, Waker};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWrite, AsyncWriteExt};

#[tokio::test]
async fn protocol_detection_does_not_split_response_writes_or_replay_a_cancelled_tail() {
    tokio::time::timeout(Duration::from_secs(30), async {
        let (socket, mut client) = tokio::io::duplex(5);
        let inner: BoxedApiIo = Box::new(socket);
        assert!(inner.is_write_vectored());
        let mut server: BoxedApiIo = Box::new(replay_prefix(b"PRI", inner));
        assert!(
            server.is_write_vectored(),
            "keep the underlying socket capability"
        );
        let combined = [
            IoSlice::new(&[]),
            IoSlice::new(b"AB"),
            IoSlice::new(b"CDEF"),
        ];
        assert_eq!(
            server
                .write_vectored(&combined)
                .await
                .expect("one accepted prefix"),
            5
        );
        {
            let mut cx = Context::from_waker(Waker::noop());
            let replacement = [IoSlice::new(b"obsolete")];
            assert!(
                Pin::new(&mut server)
                    .poll_write_vectored(&mut cx, &replacement)
                    .is_pending()
            );
        }
        let mut first = [0_u8; 5];
        client
            .read_exact(&mut first)
            .await
            .expect("read the partial response");
        assert_eq!(&first, b"ABCDE");
        let remainder = [IoSlice::new(b"F"), IoSlice::new(b"GH")];
        assert_eq!(
            server
                .write_vectored(&remainder)
                .await
                .expect("new payload"),
            3
        );
        server.flush().await.expect("flush response");
        let mut tail = [0_u8; 3];
        client
            .read_exact(&mut tail)
            .await
            .expect("read response tail");
        assert_eq!(&tail, b"FGH");
        client.write_all(b" *").await.expect("request tail");
        let mut request = [0_u8; 5];
        server
            .read_exact(&mut request)
            .await
            .expect("original request prefix");
        assert_eq!(&request, b"PRI *");
        drop(client);
        let error = server
            .write_vectored(&combined)
            .await
            .expect_err("closed peer");
        assert_eq!(error.kind(), io::ErrorKind::BrokenPipe);
    })
    .await
    .expect("bounded request and response");
}

struct Scalar;

impl AsyncWrite for Scalar {
    fn poll_write(
        self: Pin<&mut Self>,
        _: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Poll::Ready(Ok(buf.len()))
    }
    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
    fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

#[tokio::test]
async fn prefix_retains_a_scalar_writer_capability_and_progress() {
    let mut server = replay_prefix(&[1], Scalar);
    assert!(!server.is_write_vectored());
    let buffers = [IoSlice::new(&[]), IoSlice::new(b"xy"), IoSlice::new(b"z")];
    assert_eq!(
        server
            .write_vectored(&buffers)
            .await
            .expect("first nonempty slice"),
        2
    );
}
