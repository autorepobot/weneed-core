// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Byte-stream consumption of HTTP/2 DATA. Each adapter decides how
//! response status, trailers and peer resets affect its own protocol.

use bytes::{Buf, Bytes};
use h2::RecvStream;
use std::task::{Context, Poll, ready};
use tokio::io::ReadBuf;

fn remote_no_error(error: &h2::Error) -> bool {
    error.is_remote() && error.is_reset() && error.reason() == Some(h2::Reason::NO_ERROR)
}

/// RFC 9113 section 8.1. Callers supply the reset and the state of the
/// same client stream. This says nothing about the upload draining.
#[must_use]
pub fn response_preceded_reset(error: &h2::Error, state: &h2::SendState) -> bool {
    remote_no_error(error)
        && state.remote_reset.is_some_and(|reset| {
            reset.after_end_stream && reset.reason == h2::Reason::NO_ERROR
        })
}

/// Check real payload ownership. Protocols that require proof of a local
/// empty END also check the two terminal flags on the send state.
#[must_use]
pub fn payload_drained(state: &h2::SendState) -> bool {
    state.queued_data_bytes == 0
        && state.codec_pending_data_bytes == 0
        && state.discarded_data_bytes == 0
        && !state.peer_excluded_by_goaway
}

/// Owns a receive stream and at most one unconsumed DATA suffix.
pub struct H2BodyReader {
    stream: RecvStream,
    suffix: Bytes,
}

impl H2BodyReader {
    #[must_use]
    pub const fn new(stream: RecvStream) -> Self {
        Self {
            stream,
            suffix: Bytes::new(),
        }
    }

    /// Returns the number of delivered bytes. On a nonempty destination,
    /// zero marks the end of DATA. Empty frames do not signal EOF.
    ///
    /// # Errors
    /// Reports a peer or driver error, or a failed flow-control update.
    pub fn poll_data(
        &mut self,
        cx: &mut Context<'_>,
        output: &mut ReadBuf<'_>,
    ) -> Poll<Result<usize, h2::Error>> {
        if output.remaining() == 0 {
            return Poll::Ready(Ok(0));
        }
        // Bound work even when a peer sends a burst of empty DATA frames.
        for _ in 0..8 {
            if self.suffix.is_empty() {
                let Some(next) = ready!(self.stream.poll_data(cx)) else {
                    return Poll::Ready(Ok(0));
                };
                let data = next?;
                if data.is_empty() {
                    continue;
                }
                self.suffix = data;
            }
            let count = self.suffix.len().min(output.remaining());
            // Credit only what fits. A failed release must not hide bytes
            // already written into a caller's ReadBuf.
            self.stream.flow_control().release_capacity(count)?;
            output.put_slice(&self.suffix[..count]);
            if count == self.suffix.len() {
                // Advancing an empty Bytes view would still pin its backing
                // allocation for the rest of an idle connection.
                self.suffix = Bytes::new();
            } else {
                self.suffix.advance(count);
            }
            return Poll::Ready(Ok(count));
        }
        cx.waker().wake_by_ref();
        Poll::Pending
    }

    /// Poll only after the final DATA has been consumed.
    ///
    /// # Errors
    /// Reports malformed or unavailable trailers.
    pub fn poll_trailers(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<Result<Option<http::HeaderMap>, h2::Error>> {
        self.stream.poll_trailers(cx)
    }

    /// For split readers without a send handle. The local h2 receive state
    /// retains whether the peer ended the response before resetting it.
    #[must_use]
    pub fn complete_response_before_reset(&self, error: &h2::Error) -> bool {
        remote_no_error(error) && self.suffix.is_empty() && self.stream.is_end_stream()
    }

    #[cfg(any(test, feature = "test-support"))]
    pub fn used_capacity(&mut self) -> usize {
        self.stream.flow_control().used_capacity()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::future::poll_fn;
    use std::sync::Arc;
    use std::time::Duration;
    use tokio::task::JoinSet;

    async fn read(body: &mut H2BodyReader, output: &mut [u8]) -> usize {
        let mut view = ReadBuf::new(output);
        poll_fn(|cx| body.poll_data(cx, &mut view))
            .await
            .expect("read body")
    }

    #[tokio::test]
    async fn last_byte_releases_the_frame_while_the_stream_stays_open() {
        tokio::time::timeout(Duration::from_secs(30), async {
            let (a, b) = tokio::io::duplex(8192);
            let (client, server) = tokio::join!(h2::client::handshake(a), h2::server::handshake(b));
            let (mut client, driver) = client.expect("client");
            let mut server = server.expect("server");
            let mut tasks = JoinSet::new();
            tasks.spawn(async move { driver.await.expect("client IO") });
            let request = http::Request::get("https://localhost/")
                .body(())
                .expect("request");
            let (reply, _sender) = client.send_request(request, true).expect("send request");
            let (_request, mut respond) =
                server.accept().await.expect("request").expect("incoming");
            let mut tx = respond
                .send_response(http::Response::new(()), false)
                .expect("reply");
            tasks.spawn(async move { assert!(server.accept().await.is_none()) });
            tx.send_data(vec![0xa5; 4096].into(), false)
                .expect("first frame");
            let mut body = H2BodyReader::new(reply.await.expect("headers").into_body());
            let mut head = [0; 1];
            assert_eq!(read(&mut body, &mut head).await, 1);
            assert_eq!(head, [0xa5]);
            assert_eq!(body.used_capacity(), 4095);
            // Retain a weak observer of the exact unread suffix.
            let owner = Arc::<[u8]>::from(body.suffix.as_ref());
            let lease = Arc::downgrade(&owner);
            body.suffix = Bytes::from_owner(owner);
            assert_eq!(read(&mut body, &mut []).await, 0);
            assert_eq!(body.used_capacity(), 4095);
            let mut data = vec![0; 4094];
            assert_eq!(read(&mut body, &mut data).await, data.len());
            assert_eq!(data, vec![0xa5; 4094]);
            assert_eq!(body.used_capacity(), 1);
            assert_eq!(lease.strong_count(), 1);
            assert_eq!(read(&mut body, &mut head).await, 1);
            assert_eq!(body.used_capacity(), 0);
            assert_eq!(
                lease.strong_count(),
                0,
                "delivered DATA retained until another read"
            );
            tx.send_data(Bytes::from_static(b"z"), true)
                .expect("final frame");
            assert_eq!(read(&mut body, &mut head).await, 1);
            assert_eq!(head, *b"z");
            assert_eq!(read(&mut body, &mut head).await, 0);
            tasks.shutdown().await;
        })
        .await
        .expect("live sender is not needed to release a consumed allocation");
    }
}
