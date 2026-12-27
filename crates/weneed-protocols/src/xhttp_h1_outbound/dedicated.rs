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
    end: End,
}

impl Dedicated {
    pub(super) fn exchange(primary: H1ConnectionIo, download: Option<XhttpDownloadStream>) -> Self {
        Self {
            primary,
            download,
            end: End::Open,
        }
    }

    pub(super) fn download(primary: H1ConnectionIo) -> Self {
        // The GET request was fully flushed by open_leg.
        Self {
            primary,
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
        if self.download.is_some() && close.sending() {
            close.check_deadline(cx)?;
            ready!(Self::poll_post_response(&mut self.primary, cx))?;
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
