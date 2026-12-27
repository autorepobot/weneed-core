// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Bounded adapter from the native, future-based upload API to `AsyncWrite`.
use super::{NativeSocksWrite, NativeStreamingWrite};
use std::io;
use std::pin::Pin;
use std::task::{Context, Poll, ready};
use tokio::io::AsyncWrite;
use weneed_platform_net::buffered_write::BufferedWrite;

const MAX_BUFFER: usize = 32 * 1024;

type SubmitEnd<W> = Pin<Box<dyn Future<Output = io::Result<Option<Box<W>>>> + Send>>;

enum Shutdown<W> {
    Open,
    Submitting(SubmitEnd<W>),
    AwaitingResponse(Box<W>),
    Closed,
    Failed(io::ErrorKind),
}

pub(super) struct CarrierWriter<W> {
    output: BufferedWrite<W>,
    shutdown: Shutdown<W>,
}

impl<W: NativeStreamingWrite + Send + Unpin + 'static> CarrierWriter<W> {
    pub(super) const fn new(writer: W) -> Self {
        Self {
            output: BufferedWrite::new(writer),
            shutdown: Shutdown::Open,
        }
    }

    pub(super) fn idle(&self) -> Option<&W> {
        self.output.idle()
    }

    fn poll_payload(
        &mut self,
        cx: &mut Context<'_>,
        count: usize,
        copy: impl FnOnce() -> Vec<u8>,
    ) -> Poll<io::Result<usize>> {
        self.output.poll_submit(cx, count, |mut writer| {
            let payload = copy();
            async move {
                let result = write_payload(&mut writer, &payload).await;
                if result.is_err() {
                    writer.abort_session();
                }
                (writer, result)
            }
        })
    }

    fn poll_closing(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match &mut self.shutdown {
            Shutdown::Open | Shutdown::AwaitingResponse(_) | Shutdown::Closed => {}
            Shutdown::Failed(kind) => return Poll::Ready(Err((*kind).into())),
            Shutdown::Submitting(future) => {
                self.shutdown = match ready!(future.as_mut().poll(cx)) {
                    Ok(Some(owner)) => Shutdown::AwaitingResponse(owner),
                    Ok(None) => Shutdown::Closed,
                    Err(error) => return Poll::Ready(Err(self.fail(error))),
                };
            }
        }
        Poll::Ready(Ok(()))
    }

    fn fail(&mut self, error: io::Error) -> io::Error {
        let error = weneed_platform_net::buffered_write::terminal_io_error(error);
        self.shutdown = Shutdown::Failed(error.kind());
        error
    }

    /// Only the returned carrier owner can call this, after joining the
    /// decoder and request end. Never resubmit an already accepted upload.
    pub(super) async fn finish_response(&mut self) -> io::Result<()> {
        match &mut self.shutdown {
            Shutdown::Closed => Ok(()),
            Shutdown::Failed(kind) => Err((*kind).into()),
            Shutdown::AwaitingResponse(owner) => {
                if let Err(error) = owner.close_session().await {
                    return Err(self.fail(error));
                }
                self.shutdown = Shutdown::Closed;
                Ok(())
            }
            Shutdown::Open | Shutdown::Submitting(_) => Err(io::ErrorKind::NotConnected.into()),
        }
    }
}

async fn write_payload(writer: &mut impl NativeSocksWrite, mut input: &[u8]) -> io::Result<()> {
    while !input.is_empty() {
        let count = writer.write(input).await?;
        if count == 0 {
            return Err(io::ErrorKind::WriteZero.into());
        }
        input = input.get(count..).ok_or(io::ErrorKind::InvalidData)?;
    }
    Ok(())
}

impl<W: NativeStreamingWrite + Send + Unpin + 'static> AsyncWrite for CarrierWriter<W> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let part = &buf[..buf.len().min(MAX_BUFFER)];
        self.poll_payload(cx, part.len(), || part.to_vec())
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        let mut count = 0;
        for buf in bufs {
            count += buf.len().min(MAX_BUFFER - count);
            if count == MAX_BUFFER {
                break;
            }
        }
        self.poll_payload(cx, count, || {
            let mut payload = Vec::with_capacity(count);
            for slice in bufs {
                let take = slice.len().min(count - payload.len());
                payload.extend_from_slice(&slice[..take]);
                if payload.len() == count {
                    break;
                }
            }
            payload
        })
    }

    fn is_write_vectored(&self) -> bool {
        true
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        ready!(self.output.poll_drain(cx))?;
        self.poll_closing(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        ready!(self.output.poll_drain(cx))?;
        if let Some(mut writer) = self.output.take_idle() {
            self.shutdown = Shutdown::Submitting(Box::pin(async move {
                let retirement = writer.end_policy().retirement();
                if let Err(error) = writer.finish_upload().await {
                    writer.abort_session();
                    return Err(error);
                }
                if retirement == crate::native_socks_transport::ResponseRetirement::AfterResponseFraming {
                    return Ok(Some(Box::new(writer)));
                }
                writer.close_session().await?;
                Ok(None)
            }));
        }
        self.poll_closing(cx)
    }
}

#[cfg(test)]
mod tests;
