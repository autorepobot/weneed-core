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

pub(super) struct CarrierWriter<W> {
    output: BufferedWrite<W>,
    shutdown: Option<Pin<Box<dyn Future<Output = io::Result<()>> + Send>>>,
    failed_shutdown: Option<io::ErrorKind>,
}

impl<W: NativeStreamingWrite + Send + Unpin + 'static> CarrierWriter<W> {
    pub(super) const fn new(writer: W) -> Self {
        Self {
            output: BufferedWrite::new(writer),
            shutdown: None,
            failed_shutdown: None,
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
        if let Some(kind) = self.failed_shutdown {
            return Poll::Ready(Err(kind.into()));
        }
        if let Some(future) = &mut self.shutdown {
            let result = ready!(future.as_mut().poll(cx));
            self.shutdown = None;
            if let Err(error) = result {
                let error = weneed_platform_net::buffered_write::terminal_io_error(error);
                self.failed_shutdown = Some(error.kind());
                return Poll::Ready(Err(error));
            }
        }
        Poll::Ready(Ok(()))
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
            self.shutdown = Some(Box::pin(async move {
                if let Err(error) = writer.finish_upload().await {
                    writer.abort_session();
                    return Err(error);
                }
                writer.close_session().await
            }));
        }
        self.poll_closing(cx)
    }
}

#[cfg(test)]
mod tests;
