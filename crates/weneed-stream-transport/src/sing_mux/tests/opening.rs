// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::*;
use std::time::Duration;

fn request() -> StreamRequest {
    StreamRequest {
        flags: 0,
        destination: Destination {
            address: Address::Domain("opening.test".to_owned()),
            port: 443,
        },
    }
}

#[derive(Default)]
struct Sink {
    wire: Vec<u8>,
    offers: Vec<usize>,
    fault: Option<io::ErrorKind>,
    block_flush: bool,
    short: Option<usize>,
    flushes: usize,
}

impl AsyncWrite for Sink {
    fn poll_write(
        mut self: Pin<&mut Self>,
        _: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.offers.push(data.len());
        if let Some(kind) = self.fault {
            return Poll::Ready(Err(kind.into()));
        }
        let n = self.short.take().unwrap_or(data.len()).min(data.len());
        self.wire.extend_from_slice(&data[..n]);
        Poll::Ready(Ok(n))
    }
    fn poll_flush(mut self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.flushes += 1;
        if self.block_flush {
            Poll::Pending
        } else {
            Poll::Ready(Ok(()))
        }
    }
    fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

#[tokio::test]
async fn request_and_status_share_one_bounded_offer_with_the_first_payload() {
    let req = request();
    let prefix = req.encode().expect("request");
    let payload = vec![89; 128 * 1024];
    for cap in [256, 4096, 15_991, 16_375] {
        let mut client =
            SingMuxClientStream::new_with_preferred_write_chunk(Sink::default(), &req, Some(cap))
                .expect("stream");
        let n = client.write(&payload).await.expect("bounded opening");
        assert_eq!(n, cap - prefix.len());
        assert_eq!(client.inner.offers, [cap]);
        client.write_all(&payload[n..]).await.expect("rest");
        assert!(client.inner.offers.iter().all(|&n| n <= cap));
        assert_eq!(client.inner.wire, [prefix.as_slice(), &payload].concat());
        let mut server =
            SingMuxServerStream::new_with_preferred_write_chunk(Sink::default(), Some(cap));
        let n = server.write(&payload).await.expect("bounded status");
        assert_eq!(n, cap - 1);
        assert_eq!(server.inner.offers, [cap]);
        server.write_all(&payload[n..]).await.expect("rest");
        assert!(server.inner.offers.iter().all(|&n| n <= cap));
        assert_eq!(
            server.inner.wire,
            [&[STREAM_STATUS_SUCCESS][..], &payload].concat()
        );
    }
}

#[tokio::test]
async fn cancelled_prefix_never_charges_or_replays_the_old_payload() {
    let req = request();
    let prefix = req.encode().expect("request");
    for take in [1, prefix.len()] {
        let sink = Sink {
            short: Some(take),
            ..Default::default()
        };
        let mut client = SingMuxClientStream::new_with_preferred_write_chunk(sink, &req, Some(512))
            .expect("stream");
        std::future::poll_fn(|cx| {
            assert!(Pin::new(&mut client).poll_write(cx, b"old").is_pending());
            Poll::Ready(())
        })
        .await;
        client
            .write_all(b"replacement")
            .await
            .expect("second caller");
        assert_eq!(
            client.inner.wire,
            [prefix.as_slice(), b"replacement"].concat()
        );
    }
}

#[test]
fn opening_write_releases_the_prefix_before_drain_or_next_caller() {
    use super::super::opening::Opening;
    use std::sync::Arc;

    let mut cx = Context::from_waker(std::task::Waker::noop());
    for accepted in [3, 4] {
        let owner: Arc<[u8]> = Arc::from(&b"abcd"[..]);
        let retained = Arc::downgrade(&owner);
        let mut opening = Opening::new(bytes::Bytes::from_owner(owner), Some(32));
        let mut writer = Sink {
            short: Some(1),
            ..Sink::default()
        };
        assert!(
            opening
                .poll_write(&mut writer, &mut cx, b"old")
                .is_pending()
        );
        assert!(
            retained.upgrade().is_some(),
            "a partial prefix must stay live"
        );
        writer.short = Some(accepted);
        let result = opening.poll_write(&mut writer, &mut cx, b"new");
        if accepted == 3 {
            assert!(result.is_pending());
            assert_eq!(writer.wire, b"abcd");
        } else {
            assert!(matches!(result, Poll::Ready(Ok(1))));
            assert_eq!(writer.wire, b"abcdn");
        }
        assert!(
            retained.upgrade().is_none(),
            "completed prefix still allocated after write"
        );
        assert!(!opening.unsent());
    }
}

#[test]
fn opening_flush_releases_the_prefix_even_when_carrier_flush_blocks() {
    use super::super::opening::Opening;
    use std::sync::Arc;

    let mut cx = Context::from_waker(std::task::Waker::noop());
    let owner: Arc<[u8]> = Arc::from(&b"prefix"[..]);
    let retained = Arc::downgrade(&owner);
    let mut opening = Opening::new(bytes::Bytes::from_owner(owner), Some(2));
    let mut writer = Sink {
        block_flush: true,
        ..Sink::default()
    };
    assert!(
        opening
            .poll_flush(Pin::new(&mut writer), &mut cx)
            .is_pending()
    );
    assert!(
        retained.upgrade().is_none(),
        "completed prefix still allocated while flushing"
    );
    assert!(opening.awaiting_flush());
    writer.block_flush = false;
    assert!(matches!(
        opening.poll_flush(Pin::new(&mut writer), &mut cx),
        Poll::Ready(Ok(()))
    ));
    assert!(!opening.awaiting_flush());
    assert_eq!(writer.wire, b"prefix");
}

#[tokio::test]
async fn rejected_response_cannot_reinterpret_trailing_data_as_success() {
    tokio::time::timeout(Duration::from_secs(20), async {
        let (io, mut peer) = tokio::io::duplex(512);
        let mut stream = SingMuxClientStream::new(io, &request()).expect("stream");
        peer.write_all(&[0xff, STREAM_STATUS_SUCCESS, 0x55])
            .await
            .expect("script response");
        let mut byte = [0; 1];
        for _ in 0..2 {
            assert_eq!(
                stream
                    .read(&mut byte)
                    .await
                    .expect_err("invalid response must stay terminal")
                    .kind(),
                io::ErrorKind::InvalidData
            );
        }
    })
    .await
    .expect("bounded parse");
}

#[tokio::test]
async fn failed_status_write_is_visible_even_when_shutdown_succeeds() {
    let writer = Sink {
        fault: Some(io::ErrorKind::BrokenPipe),
        ..Default::default()
    };
    let stream = SingMuxServerStream::new(writer);
    assert_eq!(
        stream
            .send_error_and_close("refused")
            .await
            .expect_err("undelivered error")
            .kind(),
        io::ErrorKind::BrokenPipe
    );
}

#[tokio::test]
async fn cancelled_status_flush_retries_its_barrier_without_reissuing_status() {
    let writer = Sink {
        block_flush: true,
        ..Default::default()
    };
    let mut stream = SingMuxServerStream::new(writer);
    {
        let initial = stream.send_success();
        tokio::pin!(initial);
        std::future::poll_fn(|cx| {
            assert!(initial.as_mut().poll(cx).is_pending());
            Poll::Ready(())
        })
        .await;
    }
    stream.inner.block_flush = false;
    stream.send_success().await.expect("flush retry");
    assert_eq!(stream.inner.wire, [STREAM_STATUS_SUCCESS]);
    assert_eq!(stream.inner.flushes, 2);
}

#[tokio::test]
async fn narrower_than_request_and_unhinted_openings_remain_bounded() {
    let req = request();
    let header = req.encode().expect("request");
    let payload = vec![88; 96 * 1024];
    for hint in [None, Some(0), Some(3), Some(usize::MAX)] {
        let mut client =
            SingMuxClientStream::new_with_preferred_write_chunk(Sink::default(), &req, hint)
                .expect("stream");
        let n = tokio::time::timeout(Duration::from_secs(20), client.write(&payload))
            .await
            .expect("bounded progress")
            .expect("prefix and first data");
        assert!(n > 0);
        assert!(client.inner.offers.iter().all(|&size| size <= 32 * 1024));
        assert_eq!(
            client.inner.wire,
            [header.as_slice(), &payload[..n]].concat()
        );
    }
}

#[tokio::test]
async fn response_status_resumes_short_reads_and_never_crosses_the_message() {
    tokio::time::timeout(Duration::from_secs(20), async {
        for length in [0, 1, 127, 128, 4096] {
            let text = "z".repeat(length);
            let bytes = encode_stream_error_response(&text);
            let (io, mut peer) = tokio::io::duplex(32);
            let mut client = SingMuxClientStream::new(io, &request()).expect("client");
            let send = async {
                for byte in bytes {
                    peer.write_u8(byte).await.expect("message");
                }
                peer.write_all(&[STREAM_STATUS_SUCCESS, 3])
                    .await
                    .expect("trailer");
            };
            let receive = async {
                let error = client.read_u8().await.expect_err("remote refusal");
                assert_eq!(error.kind(), io::ErrorKind::Other);
                assert_eq!(error.to_string(), format!("sing-mux remote error: {text}"));
                assert_eq!(
                    client.read_u8().await.expect_err("terminal refusal").kind(),
                    io::ErrorKind::Other
                );
                assert_eq!(
                    client
                        .write(b"unused")
                        .await
                        .expect_err("terminal stream")
                        .kind(),
                    io::ErrorKind::Other
                );
            };
            tokio::join!(send, receive);
        }
    })
    .await
    .expect("error frame progress");
}

#[tokio::test]
async fn response_status_rejects_an_overlong_varint_or_a_truncated_message() {
    for (wire, kind) in [
        (vec![1, 128, 128], io::ErrorKind::InvalidData),
        (vec![1, 129, 32], io::ErrorKind::InvalidData),
        (vec![1, 3, 4], io::ErrorKind::UnexpectedEof),
    ] {
        let (io, mut peer) = tokio::io::duplex(64);
        let mut client = SingMuxClientStream::new(io, &request()).expect("client");
        peer.write_all(&wire).await.expect("script");
        peer.shutdown().await.expect("EOF");
        for _ in 0..2 {
            assert_eq!(
                client
                    .read_u8()
                    .await
                    .expect_err("terminal parse error")
                    .kind(),
                kind
            );
        }
    }
}
