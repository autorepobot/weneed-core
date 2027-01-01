// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Observe the response boundary independently of the client's H2 stream state.
use std::io;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};

use h2::{Reason, RecvStream};
use tokio::io::{AsyncWrite, DuplexStream, WriteHalf};

#[derive(Clone, Default)]
pub(super) struct ResponseCapture(Arc<Mutex<Vec<u8>>>);

impl ResponseCapture {
    pub(super) fn observe(
        &self,
        io: DuplexStream,
    ) -> impl tokio::io::AsyncRead + AsyncWrite + Unpin {
        let (read, write) = tokio::io::split(io);
        tokio::io::join(
            read,
            TraceWriter {
                write,
                capture: self.clone(),
            },
        )
    }

    // RFC 9113 section 8.1 permits NO_ERROR after a complete response when
    // the request is still open. Independently verify every received byte,
    // END_STREAM and the reset order before accepting that specific signal.
    fn verify_complete(&self, id: u32, err: &h2::Error, data: &[u8], grpc: bool) {
        assert!(
            err.is_reset() && err.is_remote(),
            "unexpected client error: {err:?}"
        );
        assert_eq!(err.reason(), Some(Reason::NO_ERROR));
        let capture = self.0.lock().expect("test response");
        let mut bytes = capture.as_slice();
        let mut head = false;
        let mut received = Vec::new();
        let mut ended = false;
        while let Some((&[a, b, c, kind, flags, w, x, y, z], rest)) = bytes.split_first_chunk::<9>()
        {
            let size = usize::try_from(u32::from_be_bytes([0, a, b, c])).expect("frame size");
            let (payload, next) = rest.split_at_checked(size).expect("complete H2 frame");
            bytes = next;
            if (u32::from_be_bytes([w, x, y, z]) & 0x7fff_ffff) != id {
                continue;
            }
            match kind {
                0 => {
                    assert!(head && !ended && !grpc);
                    assert_eq!(flags & 0x08, 0, "unexpected padded response");
                    received.extend_from_slice(payload);
                    ended = flags & 1 != 0;
                }
                1 => {
                    assert!(!head && !ended && !payload.is_empty());
                    assert_eq!(flags & 0x04, 0x04, "END_HEADERS required");
                    head = true;
                    ended = flags & 1 != 0;
                    assert_eq!(ended, grpc, "only gRPC errors are trailers-only");
                }
                3 => {
                    assert!(ended, "RST_STREAM preceded the complete response");
                    assert_eq!(data, received);
                    assert_eq!(payload, &0_u32.to_be_bytes());
                    return;
                }
                _ => panic!("unexpected stream frame: {kind}"),
            }
        }
        panic!("client reset without a matching wire reset");
    }

    pub(super) async fn inspect(&self, response: http::Response<RecvStream>) -> Option<String> {
        let initial = response.headers().get("grpc-status").cloned();
        let mut body = response.into_body();
        let mut received = Vec::new();
        while let Some(data) = body.data().await {
            match data {
                Ok(chunk) => {
                    received.extend_from_slice(&chunk);
                    body.flow_control()
                        .release_capacity(chunk.len())
                        .expect("return capacity");
                }
                Err(err) => {
                    self.verify_complete(
                        body.stream_id().as_u32(),
                        &err,
                        &received,
                        initial.is_some(),
                    );
                    if initial.is_none() {
                        let error: serde_json::Value = serde_json::from_slice(&received)
                            .expect("complete JSON error before reset");
                        assert_eq!(error["error"], "authentication session expired or revoked");
                        assert!(error.get("ticket").is_none());
                    }
                    return initial.map(|s| s.to_str().expect("grpc-status").to_owned());
                }
            }
        }
        let tail = body.trailers().await.expect("response trailers");
        initial
            .or_else(|| tail?.get("grpc-status").cloned())
            .map(|value| value.to_str().expect("gRPC status").to_owned())
    }
}

struct TraceWriter {
    write: WriteHalf<DuplexStream>,
    capture: ResponseCapture,
}

impl AsyncWrite for TraceWriter {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        src: &[u8],
    ) -> Poll<io::Result<usize>> {
        let len = std::task::ready!(Pin::new(&mut self.write).poll_write(cx, src))?;
        self.capture
            .0
            .lock()
            .expect("response trace")
            .extend_from_slice(&src[..len]);
        Poll::Ready(Ok(len))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.write).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.write).poll_shutdown(cx)
    }
}
