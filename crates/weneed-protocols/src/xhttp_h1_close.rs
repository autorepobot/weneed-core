// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Bounded retirement for completed HTTP/1.1 messages. The local write close
//! is mandatory. A subsequent peer notification is a distinct transport
//! observation (RFC 9112 sections 9.6 and 9.8).

use std::io;
use std::pin::Pin;
use std::task::{Context, Poll, ready};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::time::{Instant, Sleep};

#[cfg(test)]
#[path = "unit_tests/xhttp_h1_close.rs"]
mod tests;

pub(crate) const PEER_GRACE: Duration = Duration::from_millis(250);

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum PeerEnd {
    NotRequested,
    Confirmed,
    Deadline,
    Disconnect(io::ErrorKind),
}

impl PeerEnd {
    pub(crate) fn observe(self, role: &'static str) {
        let kind = match self {
            Self::NotRequested => return,
            Self::Confirmed => "h1:peer_closed",
            Self::Deadline => "h1:peer_close_wait_elapsed",
            Self::Disconnect(_) => "h1:peer_disconnected",
        };
        weneed_transport_core::diag_observe::note_lifecycle_event(kind, || {
            format!("{role} {self:?}")
        });
    }
}

fn late_disconnect(error: &io::Error) -> bool {
    if let Some(source) = error.get_ref() {
        // In particular, a truncated TLS record and network admission failures
        // must not be mistaken for an omitted final notification.
        return error.kind() == io::ErrorKind::UnexpectedEof
            && (source.is::<weneed_stream_transport::reality_async::MissingPeerCloseNotify>()
                || matches!(
                    source.downcast_ref::<crate::raw_tls_async::RawTlsEof>(),
                    Some(crate::raw_tls_async::RawTlsEof::MissingCloseNotify)
                ));
    }
    matches!(
        error.kind(),
        io::ErrorKind::ConnectionReset
            | io::ErrorKind::ConnectionAborted
            | io::ErrorKind::NotConnected
            | io::ErrorKind::BrokenPipe
    )
}

pub(crate) struct Shutdown {
    deadline: Pin<Box<Sleep>>,
    observe_peer: bool,
    sent: bool,
}

impl Shutdown {
    pub(crate) fn new(budget: Duration, observe_peer: bool) -> Self {
        Self {
            deadline: Box::pin(tokio::time::sleep(budget)),
            observe_peer,
            sent: false,
        }
    }

    pub(crate) fn sending(&self) -> bool {
        !self.sent
    }

    /// The streaming writer already submitted the local end. Transfer only
    /// peer observation, without restarting the original deadline.
    fn resume_observation(&mut self, deadline: Instant) {
        self.sent = true;
        self.deadline.as_mut().reset(deadline);
    }

    pub(crate) async fn finish_server<I: AsyncRead + AsyncWrite + Unpin + ?Sized>(
        &mut self,
        channel: &mut I,
        streaming: weneed_xhttp::xhttp_h1_server::H1StreamShutdown,
        cancellation: &crate::CancellationToken,
    ) -> io::Result<PeerEnd> {
        if let Some(submitted) = streaming.into_result() {
            self.resume_observation(submitted?);
        }
        tokio::select! {
            biased;
            () = cancellation.cancelled() => {
                self.skip_observation();
                std::future::poll_fn(|cx| self.poll(cx, channel)).await
            }
            result = std::future::poll_fn(|cx| self.poll(cx, channel)) => result,
        }
    }

    pub(crate) fn skip_observation(&mut self) {
        self.observe_peer = false;
    }

    pub(crate) fn check_deadline(&mut self, cx: &mut Context<'_>) -> io::Result<()> {
        if self.deadline.as_mut().poll(cx).is_ready() {
            return Err(io::ErrorKind::TimedOut.into());
        }
        Ok(())
    }

    pub(crate) fn poll<I: AsyncRead + AsyncWrite + Unpin + ?Sized>(
        &mut self,
        cx: &mut Context<'_>,
        channel: &mut I,
    ) -> Poll<io::Result<PeerEnd>> {
        self.poll_end(cx, channel, &mut [0], false)
    }

    /// A consumer that explicitly abandoned the download can still have
    /// unread replies in flight. Do not count them as delivered. A completed
    /// HTTP response always uses the strict, one-byte check above.
    #[cfg(feature = "udp-relay")]
    pub(crate) fn poll_withdrawal<I: AsyncRead + AsyncWrite + Unpin + ?Sized>(
        &mut self,
        cx: &mut Context<'_>,
        channel: &mut I,
    ) -> Poll<io::Result<PeerEnd>> {
        self.poll_end(cx, channel, &mut [0; 2048], true)
    }

    fn poll_end<I: AsyncRead + AsyncWrite + Unpin + ?Sized>(
        &mut self,
        cx: &mut Context<'_>,
        channel: &mut I,
        storage: &mut [u8],
        withdrawing: bool,
    ) -> Poll<io::Result<PeerEnd>> {
        if !self.sent {
            self.check_deadline(cx)?;
            ready!(Pin::new(&mut *channel).poll_shutdown(cx))?;
            self.sent = true;
            let bound = self.deadline.deadline().min(Instant::now() + PEER_GRACE);
            self.deadline.as_mut().reset(bound);
        }
        if !self.observe_peer {
            return Poll::Ready(Ok(PeerEnd::NotRequested));
        }
        // At this point the HTTP terminator and the local shutdown were both
        // accepted. Keep the read side alive long enough to avoid a TCP reset
        // caused by dropping a socket while the peer is also closing.
        if self.deadline.as_mut().poll(cx).is_ready() {
            return Poll::Ready(Ok(PeerEnd::Deadline));
        }
        let mut input = ReadBuf::new(storage);
        match ready!(Pin::new(channel).poll_read(cx, &mut input)) {
            Ok(()) if input.filled().is_empty() => Poll::Ready(Ok(PeerEnd::Confirmed)),
            Ok(()) if withdrawing => {
                cx.waker().wake_by_ref();
                Poll::Pending
            }
            Ok(()) => Poll::Ready(Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "unexpected application data after terminal H1 message",
            ))),
            Err(error) if late_disconnect(&error) => {
                Poll::Ready(Ok(PeerEnd::Disconnect(error.kind())))
            }
            Err(error) => Poll::Ready(Err(error)),
        }
    }
}
