// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Retirement of dedicated H1 streams. Reusable packet POSTs own a different
//! request/response lifecycle and must never run this shutdown path.

use super::{H1ConnectionIo, PathLease, XhttpDownloadStream, poll_socket_result};
use crate::xhttp_h1_close::Shutdown;
use std::io;
use std::pin::Pin;
use std::task::{Context, Poll, ready};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

// Both application directions have already finished. A delayed POST response
// and local carrier shutdown share one non-renewing deadline.
const RETIREMENT_LIMIT: Duration = Duration::from_secs(3);

#[cfg(all(test, feature = "udp-relay"))]
#[tokio::test(start_paused = true)]
async fn single_request_close_preserves_the_readers_expired_shutdown() {
    use tokio::io::AsyncWriteExt;
    let (mut client, _peer, _) = super::retirement_tests::connected(false).await;
    let signal = crate::CancellationToken::new();
    client.session.datagram_close = Some(signal.clone());
    client.shutdown().await.expect("upload only");
    // Model a cancelled read that saw the terminal and suspended during
    // the local shutdown. The original deadline must remain authoritative.
    client.io.end = End::Retiring(Half::Download, Shutdown::new(RETIREMENT_LIMIT, true));
    tokio::time::advance(RETIREMENT_LIMIT + Duration::from_secs(1)).await;
    signal.cancel();
    for _ in 0..2 {
        let error = client.shutdown().await.expect_err("shutdown was not completed");
        assert_eq!(error.kind(), io::ErrorKind::TimedOut);
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Half {
    Upload,
    Download,
}

enum End {
    Open,
    Returned(Half),
    Retiring(Half, Shutdown),
    Closed,
    Failed(io::ErrorKind),
}

pub(super) struct Dedicated {
    primary: H1ConnectionIo,
    download: Option<XhttpDownloadStream>,
    // The POST response remains outstanding even after relinquishing a GET.
    split_post: bool,
    #[cfg(feature = "udp-relay")]
    datagram: Option<Box<DatagramRetirement>>,
    end: End,
}

#[cfg(feature = "udp-relay")]
#[derive(Default)]
struct DatagramRetirement {
    reader: Option<std::task::Waker>,
    wait: Option<Pin<Box<tokio::time::Sleep>>>,
    withdrawal: Option<Shutdown>,
}

impl Dedicated {
    pub(super) fn exchange(primary: H1ConnectionIo, download: Option<XhttpDownloadStream>) -> Self {
        Self {
            primary,
            split_post: download.is_some(),
            #[cfg(feature = "udp-relay")]
            datagram: None,
            download,
            end: End::Open,
        }
    }

    pub(super) fn download(primary: H1ConnectionIo) -> Self {
        // The GET request was fully flushed by open_leg.
        Self {
            primary,
            split_post: false,
            #[cfg(feature = "udp-relay")]
            datagram: None,
            download: None,
            end: End::Returned(Half::Upload),
        }
    }

    pub(super) fn network_lease(&self) -> Option<&PathLease> {
        self.primary.io.network_lease()
    }

    pub(super) const fn preferred_write_chunk(&self) -> Option<usize> {
        self.primary.preferred_write_chunk()
    }

    fn poll_post_response(
        primary: &mut H1ConnectionIo,
        cx: &mut Context<'_>,
    ) -> Poll<io::Result<()>> {
        let mut padding = [0; 4096];
        let mut discarded = ReadBuf::new(&mut padding);
        ready!(Pin::new(primary).poll_read(cx, &mut discarded))?;
        if discarded.filled().is_empty() {
            return Poll::Ready(Ok(()));
        }
        // Give the GET body and the deadline a turn even for continuous padding.
        cx.waker().wake_by_ref();
        Poll::Pending
    }

    fn poll_payload(
        &mut self,
        cx: &mut Context<'_>,
        output: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.download.is_some()
            && let Poll::Ready(result) = Self::poll_post_response(&mut self.primary, cx)
        {
            result?;
        }
        match &mut self.download {
            Some(download) => Pin::new(download.as_mut()).poll_read(cx, output),
            None => Pin::new(&mut self.primary).poll_read(cx, output),
        }
    }

    fn poll_retirement(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let End::Retiring(_, close) = &mut self.end else {
            return Poll::Ready(Err(io::Error::other("missing H1 retirement owner")));
        };
        if self.split_post && close.sending() {
            close.check_deadline(cx)?;
            // A server may hold the POST response for late datagrams until
            // it sees the GET close. Allow an in-flight response first.
            // Expiring this grace never acknowledges the POST: it only
            // abandons the GET, under the original retirement deadline.
            #[cfg(feature = "udp-relay")]
            if let Some(datagram) = &mut self.datagram
                && let Some(wait) = &mut datagram.wait
                && wait.as_mut().poll(cx).is_ready()
            {
                datagram.wait = None;
                drop(self.download.take());
            }
            ready!(Self::poll_post_response(&mut self.primary, cx))?;
            // A complete early POST makes the GET grace unnecessary. Do
            // not retain the reader through a possibly blocked TLS shutdown.
            #[cfg(feature = "udp-relay")]
            if self.datagram.as_mut().is_some_and(|state| state.wait.take().is_some()) {
                drop(self.download.take());
            }
        }
        if !self.primary.incoming.is_empty() {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "trailing bytes after dedicated H1 response",
            )));
        }
        let result = close.poll(cx, &mut self.primary.io);
        let peer = ready!(poll_socket_result(result, cx))?;
        peer.observe(if self.primary.method == "GET" {
            "client_download"
        } else {
            "client_upload"
        });
        Poll::Ready(Ok(()))
    }

    #[cfg(feature = "udp-relay")]
    pub(super) fn poll_datagram_read(
        &mut self,
        cx: &mut Context<'_>,
        target: &mut ReadBuf<'_>,
        closed: bool,
    ) -> Poll<io::Result<()>> {
        if target.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        // Full close transfers the final response to the writer. A reader
        // woken during handoff must never replace the new owner's waker.
        if closed {
            return Poll::Ready(Err(io::ErrorKind::ConnectionAborted.into()));
        }
        let result = Pin::new(&mut *self).poll_read(cx, target);
        if result.is_ready() {
            if let Some(state) = self.datagram.as_mut() {
                state.reader = None;
            }
        } else {
            let state = self.datagram.get_or_insert_with(Box::default);
            if state.reader.as_ref().is_none_or(|old| !old.will_wake(cx.waker())) {
                state.reader = Some(cx.waker().clone());
            }
        }
        result
    }

    #[cfg(feature = "udp-relay")]
    pub(super) fn poll_datagram_close(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        // Preserve the pending shutdown, including any bytes already
        // flushed and the original deadline, on both single and split H1.
        if let End::Retiring(owner, _) = &mut self.end {
            *owner = Half::Upload;
        }
        if let Some(reader) = self.datagram.as_mut().and_then(|state| state.reader.take()) {
            reader.wake();
        }
        let result = match Pin::new(&mut *self).poll_shutdown(cx) {
            Poll::Ready(Ok(())) => self.poll_datagram_end(cx),
            other => other,
        };
        if result.is_ready() {
            drop(self.download.take());
            self.datagram = None;
        }
        result
    }

    /// Full UDP association close owns any remaining POST acknowledgement.
    /// A one-way request finish never reaches this transition.
    #[cfg(feature = "udp-relay")]
    fn poll_datagram_end(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if !self.split_post && matches!(self.end, End::Returned(Half::Upload)) {
            // Only whole association retirement reaches this path. A
            // directional finish flushes the HTTP terminal and retains TLS.
            let wait = self.primary.io.has_standard_tls();
            let state = self.datagram.get_or_insert_with(Box::default);
            let notify = state.withdrawal.get_or_insert_with(|| Shutdown::new(RETIREMENT_LIMIT, wait));
            let result = ready!(poll_socket_result(notify.poll_withdrawal(cx, &mut self.primary.io), cx));
            self.end = match &result {
                Ok(_) => End::Closed,
                Err(error) => End::Failed(error.kind()),
            };
            result?.observe("datagram_download");
            return Poll::Ready(Ok(()));
        }
        if self.split_post && matches!(self.end, End::Returned(Half::Upload)) {
            let state = self.datagram.get_or_insert_with(Box::default);
            state.wait = Some(Box::pin(tokio::time::sleep(crate::xhttp_post_response::DATAGRAM_GET_GRACE)));
            return self.poll_end(cx, Half::Upload);
        }
        Poll::Ready(Ok(()))
    }

    fn poll_end(&mut self, cx: &mut Context<'_>, half: Half) -> Poll<io::Result<()>> {
        if matches!(self.end, End::Open) {
            self.end = End::Returned(half);
            return Poll::Ready(Ok(()));
        }
        // The last half owns the I/O waker and deadline across re-polls.
        if matches!(self.end, End::Returned(_)) {
            let wait = self.primary.io.has_standard_tls();
            self.end = End::Retiring(half, Shutdown::new(RETIREMENT_LIMIT, wait));
        }
        let result = self.poll_retirement(cx);
        if let Poll::Ready(outcome) = &result {
            self.end = match outcome {
                Ok(()) => End::Closed,
                Err(error) => End::Failed(error.kind()),
            };
        }
        result
    }

    fn previous(&mut self, cx: &mut Context<'_>, half: Half) -> Option<Poll<io::Result<()>>> {
        match self.end {
            End::Open => None,
            End::Returned(side) if side != half => None,
            End::Retiring(owner, _) if owner == half => Some(self.poll_end(cx, half)),
            End::Returned(_) | End::Retiring(..) | End::Closed => Some(Poll::Ready(Ok(()))),
            End::Failed(kind) => Some(Poll::Ready(Err(kind.into()))),
        }
    }
}

impl Drop for Dedicated {
    fn drop(&mut self) {
        // A plaintext FIN still allows the remote endpoint to reply. A
        // dropped, unfinished GET has no remaining user of the read half.
        if self.primary.method == "GET"
            && matches!(self.end, End::Returned(Half::Upload))
            && !matches!(self.primary.response, super::ResponseState::Complete)
            && let Some(tcp) = self.primary.io.exclusive_plain_tcp()
            && let Err(error) = socket2::SockRef::from(tcp).set_linger(Some(Duration::ZERO))
        {
            weneed_transport_core::diag_observe::note_lifecycle_event("h1:abort_failed", || {
                format!("download {:?}", error.kind())
            });
        }
    }
}

impl AsyncRead for Dedicated {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        target: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let before = target.remaining();
        if before == 0 {
            return Poll::Ready(Ok(()));
        }
        if let Some(result) = self.previous(cx, Half::Download) {
            return result;
        }
        if let Err(error) = ready!(self.poll_payload(cx, target)) {
            self.end = End::Failed(error.kind());
            return Poll::Ready(Err(error));
        }
        if target.remaining() != before {
            return Poll::Ready(Ok(()));
        }
        self.poll_end(cx, Half::Download)
    }
}

impl AsyncWrite for Dedicated {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        input: &[u8],
    ) -> Poll<io::Result<usize>> {
        if let End::Failed(kind) = self.end {
            return Poll::Ready(Err(kind.into()));
        }
        Pin::new(&mut self.primary).poll_write(cx, input)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.end {
            End::Failed(kind) => Poll::Ready(Err(kind.into())),
            End::Returned(Half::Upload) | End::Retiring(..) | End::Closed => Poll::Ready(Ok(())),
            End::Open | End::Returned(Half::Download) => Pin::new(&mut self.primary).poll_flush(cx),
        }
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if let Some(result) = self.previous(cx, Half::Upload) {
            return result;
        }
        if let Err(error) = ready!(Pin::new(&mut self.primary).poll_shutdown(cx)) {
            self.end = End::Failed(error.kind());
            return Poll::Ready(Err(error));
        }
        self.poll_end(cx, Half::Upload)
    }
}
