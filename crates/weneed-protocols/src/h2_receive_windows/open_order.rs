// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Drive real h2 requests against a byte-level peer. Stop the connection at its
//! first flush so concurrent admission and cancellation have a fixed ordering.

use std::future::Future;
use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::Duration;

use bytes::Bytes;
use h2::client::{ResponseFuture, SendRequest};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, DuplexStream, ReadBuf};
use tokio::sync::oneshot;

struct FirstFlush {
    io: DuplexStream,
    entered: Option<oneshot::Sender<()>>,
    release: Option<oneshot::Receiver<()>>,
}

impl AsyncRead for FirstFlush {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        out: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.io).poll_read(cx, out)
    }
}

impl AsyncWrite for FirstFlush {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.io).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if let Some(entered) = self.entered.take() {
            entered.send(()).expect("first flush observer");
        }
        if let Some(release) = self.release.as_mut() {
            std::task::ready!(Pin::new(release).poll(cx)).expect("release first flush");
            self.release = None;
        }
        Pin::new(&mut self.io).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.io).poll_shutdown(cx)
    }
}

async fn queue_request(sender: &SendRequest<Bytes>) -> (ResponseFuture, h2::SendStream<Bytes>) {
    let mut handle = sender.clone().ready().await.expect("client ready");
    let request = http::Request::get("https://loopback.test/order")
        .body(())
        .expect("request");
    handle.send_request(request, true).expect("enqueue request")
}

async fn read_frame(peer: &mut DuplexStream) -> (u8, u32, Vec<u8>) {
    let mut header = [0; 9];
    peer.read_exact(&mut header)
        .await
        .expect("read frame header");
    let size = u32::from_be_bytes([0, header[0], header[1], header[2]]);
    let stream = u32::from_be_bytes([header[5], header[6], header[7], header[8]]);
    let mut payload = vec![0; usize::try_from(size).expect("24-bit frame size")];
    peer.read_exact(&mut payload)
        .await
        .expect("read frame payload");
    (header[3], stream & 0x7fff_ffff, payload)
}

async fn expect_headers(peer: &mut DuplexStream, expected: u32) {
    let (kind, stream, _) = read_frame(peer).await;
    assert_eq!(
        (kind, stream),
        (1, expected),
        "unexpected first frame for stream {expected}"
    );
}

async fn reply(peer: &mut DuplexStream, id: u32, response: ResponseFuture) {
    // HEADERS, END_STREAM | END_HEADERS, HPACK static table entry 8 (200).
    let mut frame = [0, 0, 1, 1, 5, 0, 0, 0, 0, 0x88];
    frame[5..9].copy_from_slice(&id.to_be_bytes());
    peer.write_all(&frame).await.expect("reply");
    assert_eq!(response.await.expect("receive response").status(), 200);
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Opening {
    AfterControl,
    WithControl,
    CancelDuringFlush,
}

async fn check_open_order(case: Opening) {
    let (io, mut peer) = tokio::io::duplex(64 * 1024);
    let (entered, paused) = oneshot::channel();
    let (resume, release) = oneshot::channel();
    let io = FirstFlush {
        io,
        entered: Some(entered),
        release: Some(release),
    };
    let (sender, mut driver) = h2::client::Builder::new()
        .initial_connection_window_size(4 * 1024 * 1024)
        .max_send_frame_size(16_375)
        .handshake::<_, Bytes>(io)
        .await
        .expect("client handshake");

    let count = match case {
        Opening::AfterControl => 3,
        Opening::WithControl => 2,
        Opening::CancelDuringFlush => 1,
    };
    let mut requests = Vec::new();
    if case != Opening::AfterControl {
        for _ in 0..count {
            requests.push(queue_request(&sender).await);
        }
    }
    // Once poll_flush has signalled, do not poll the driver again until the
    // cancellation or the entire request batch has been submitted.
    tokio::select! {
        biased;
        result = paused => result.expect("first flush was not reached"),
        result = &mut driver => panic!("driver exited before first flush: {result:?}"),
    }
    let mut preface = [0; 24];
    peer.read_exact(&mut preface).await.expect("client preface");
    assert_eq!(&preface, b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n");
    for expected in [4, 8] {
        let (kind, sid, _) = read_frame(&mut peer).await;
        assert_eq!(
            (kind, sid),
            (expected, 0),
            "expected SETTINGS and WINDOW_UPDATE"
        );
    }
    if case == Opening::AfterControl {
        for _ in 0..count {
            requests.push(queue_request(&sender).await);
        }
    } else if case == Opening::CancelDuringFlush {
        requests[0].1.send_reset(h2::Reason::CANCEL);
    }
    resume.send(()).expect("unblock connection");
    let exercise = async {
        // Do not introduce a SETTINGS acknowledgment between queued opens.
        for index in 0..count {
            expect_headers(&mut peer, 1 + 2 * index).await;
        }
        if case == Opening::CancelDuringFlush {
            let (kind, sid, code) = read_frame(&mut peer).await;
            assert_eq!((kind, sid), (3, 1), "reset must follow the initial HEADERS");
            assert_eq!(code, u32::from(h2::Reason::CANCEL).to_be_bytes());
        }
        peer.write_all(&[0, 0, 0, 4, 0, 0, 0, 0, 0])
            .await
            .expect("peer SETTINGS");
        peer.write_all(&[0, 0, 0, 4, 1, 0, 0, 0, 0])
            .await
            .expect("peer SETTINGS ACK");
        let (kind, id, payload) = read_frame(&mut peer).await;
        assert_eq!((kind, id, payload.len()), (4, 0, 0));
        for (response, stream) in requests {
            let id = stream.stream_id().as_u32();
            if id == 1 && case == Opening::CancelDuringFlush {
                assert_eq!(
                    response.await.expect_err("cancelled request").reason(),
                    Some(h2::Reason::CANCEL)
                );
            } else {
                reply(&mut peer, id, response).await;
            }
        }
        let (response, stream) = queue_request(&sender).await;
        let id = stream.stream_id().as_u32();
        assert_eq!(id, 1 + 2 * count);
        expect_headers(&mut peer, id).await;
        reply(&mut peer, id, response).await;
    };
    tokio::select! {
        result = &mut driver => panic!("driver exited during request sequence: {result:?}"),
        () = exercise => {}
    }
    drop(sender);
    driver.await.expect("clean client shutdown");
}

async fn bounded(case: Opening) {
    tokio::time::timeout(Duration::from_secs(30), check_open_order(case))
        .await
        .unwrap_or_else(|_| panic!("HTTP/2 open order stalled in {case:?}"));
}

#[tokio::test]
async fn queued_request_headers_open_in_increasing_stream_id_order() {
    bounded(Opening::AfterControl).await;
}

#[tokio::test]
async fn initial_settings_and_window_update_do_not_reorder_new_streams() {
    bounded(Opening::WithControl).await;
}

#[tokio::test]
async fn cancelling_a_pending_open_during_flush_keeps_headers_before_reset() {
    bounded(Opening::CancelDuringFlush).await;
}
