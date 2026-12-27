// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! The logical XHTTP stream used by Core's shared VLESS application server.

use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::{Arc, OnceLock};
use std::task::{Context, Poll, ready};

use bytes::{Buf, Bytes};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, DuplexStream, ReadBuf};
use weneed_reality_server_flight::CancellationToken;
use weneed_xhttp::upload_boundary::UploadBoundary;

use weneed_xhttp::xhttp_h2_legacy::{
    LegacyDownlinkWriter, LegacySessionControl, XhttpH2LegacyApplication,
    XhttpH2LegacyApplicationUpload,
};

const CHUNK_BYTES: usize = 16 * 1024;
#[cfg(test)]
#[path = "unit_tests/xhttp_packet_lifetime.rs"]
mod packet_lifetime;
#[cfg(test)]
#[path = "unit_tests/xhttp_application_end.rs"]
mod application_end;
type Operation<T> = Pin<Box<dyn Future<Output = T> + Send>>;
type UploadResult = (Upload, Vec<u8>, io::Result<usize>);
type DownlinkResult = (Option<Downlink>, io::Result<()>);

/// The handler owns the session outcome. A pending write future can lose
/// its sender during unwinding, before the handler returns its error.
pub(crate) struct ApplicationEnd {
    boundary: UploadBoundary,
    control: Option<LegacySessionControl>,
    stop: CancellationToken,
    succeeded: bool,
}

impl ApplicationEnd {
    pub(crate) fn complete(mut self) {
        self.succeeded = true;
    }
}

impl Drop for ApplicationEnd {
    fn drop(&mut self) {
        if self.succeeded || self.stop.is_cancelled() {
            self.boundary.release_download();
        } else {
            self.boundary.reject_response();
        }
        if let Some(control) = &self.control {
            control.cancel();
        }
    }
}

enum Upload {
    Legacy(Box<XhttpH2LegacyApplicationUpload>),
    Duplex(tokio::io::ReadHalf<DuplexStream>, Option<SocketAddr>),
}

impl Upload {
    async fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        match self {
            Self::Legacy(upload) => match upload.as_mut() {
                XhttpH2LegacyApplicationUpload::Direct(reader) => reader.read_async(buffer).await,
                XhttpH2LegacyApplicationUpload::Unified(reader) => {
                    reader.read_async(buffer, true).await
                }
            },
            Self::Duplex(reader, _) => reader.read(buffer).await,
        }
    }

    fn first_data_peer(&self) -> Option<SocketAddr> {
        match self {
            Self::Legacy(upload) => match upload.as_ref() {
                XhttpH2LegacyApplicationUpload::Direct(reader) => reader.peer(),
                XhttpH2LegacyApplicationUpload::Unified(reader) => reader.first_data_peer(),
            },
            Self::Duplex(_, peer) => *peer,
        }
    }
}

enum Downlink {
    Legacy(LegacyDownlinkWriter),
    Duplex(tokio::io::WriteHalf<DuplexStream>),
}

impl Downlink {
    async fn write(&mut self, bytes: Bytes) -> io::Result<()> {
        match self {
            Self::Legacy(writer) => writer.write_async(bytes).await,
            Self::Duplex(writer) => writer.write_all(&bytes).await,
        }
    }

    async fn finish(self) -> io::Result<()> {
        match self {
            // The existing body owner sends the terminal chunk or END_STREAM.
            Self::Legacy(writer) => {
                drop(writer);
                Ok(())
            }
            Self::Duplex(mut writer) => writer.shutdown().await,
        }
    }
}

pub struct XhttpStreamIo {
    boundary: UploadBoundary,
    upload: Option<Upload>,
    reading: Option<Operation<UploadResult>>,
    buffer: io::Cursor<Vec<u8>>,
    upload_eof: bool,
    downlink: Option<Downlink>,
    writing: Option<Operation<DownlinkResult>>,
    legacy: Option<LegacySessionControl>,
    first_upload_peer: Arc<OnceLock<Option<SocketAddr>>>,
    preferred_write_chunk: Option<usize>,
}

impl XhttpStreamIo {
    #[must_use]
    pub fn duplex(stream: DuplexStream, peer: Option<SocketAddr>) -> Self {
        Self::duplex_with_chunk_limit(stream, peer, None)
    }

    #[must_use]
    pub fn duplex_with_chunk_limit(
        stream: DuplexStream,
        peer: Option<SocketAddr>,
        preferred_write_chunk: Option<usize>,
    ) -> Self {
        Self::tracked_duplex(stream, UploadBoundary::default(), peer, preferred_write_chunk)
    }

    pub(crate) fn tracked_duplex(
        stream: DuplexStream,
        boundary: UploadBoundary,
        peer: Option<SocketAddr>,
        preferred_write_chunk: Option<usize>,
    ) -> Self {
        let (upload, downlink) = tokio::io::split(stream);
        Self::new(
            Upload::Duplex(upload, peer),
            Downlink::Duplex(downlink),
            boundary,
            None,
            preferred_write_chunk,
        )
    }

    pub fn legacy(application: XhttpH2LegacyApplication) -> Self {
        let (upload, downlink, control) = application.into_duplex().into_parts();
        let preferred_write_chunk = downlink.preferred_write_chunk();
        Self::new(
            Upload::Legacy(Box::new(upload)),
            Downlink::Legacy(downlink),
            control.upload_boundary(),
            Some(control),
            preferred_write_chunk,
        )
    }

    fn new(
        upload: Upload,
        downlink: Downlink,
        boundary: UploadBoundary,
        legacy: Option<LegacySessionControl>,
        preferred_write_chunk: Option<usize>,
    ) -> Self {
        Self {
            boundary,
            upload: Some(upload),
            reading: None,
            buffer: io::Cursor::default(),
            upload_eof: false,
            downlink: Some(downlink),
            writing: None,
            legacy,
            first_upload_peer: Arc::default(),
            preferred_write_chunk,
        }
    }

    #[must_use]
    pub(crate) fn upload_boundary(&self) -> UploadBoundary {
        self.boundary.clone()
    }

    #[must_use]
    pub(crate) fn begin_application(&mut self, stop: &CancellationToken) -> ApplicationEnd {
        self.boundary.track_application();
        ApplicationEnd {
            boundary: self.boundary.clone(),
            control: self.legacy.take(),
            stop: stop.clone(),
            succeeded: false,
        }
    }

    #[must_use]
    pub const fn preferred_write_chunk(&self) -> Option<usize> {
        self.preferred_write_chunk
    }

    #[must_use]
    pub fn application_peer(&self) -> crate::raw_server_async_session::ApplicationPeer {
        crate::raw_server_async_session::ApplicationPeer::FirstUpload(Arc::clone(&self.first_upload_peer))
    }
}

impl weneed_platform_net::RecordPlaintextBudget for XhttpStreamIo {
    fn preferred_write_chunk(&self) -> Option<usize> {
        self.preferred_write_chunk
    }
}

impl AsyncRead for XhttpStreamIo {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        output: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if output.remaining() == 0 || self.upload_eof {
            return Poll::Ready(Ok(()));
        }
        if !self.buffer.has_remaining() {
            let this = &mut *self;
            if this.reading.is_none() {
                let Some(mut upload) = this.upload.take() else {
                    return Poll::Ready(Ok(()));
                };
                let mut buffer = std::mem::take(this.buffer.get_mut());
                buffer.resize(CHUNK_BYTES, 0);
                this.reading = Some(Box::pin(async move {
                    let result = upload.read(&mut buffer).await;
                    (upload, buffer, result)
                }));
            }
            let Some(read) = this.reading.as_mut() else {
                return Poll::Ready(Ok(()));
            };
            let (upload, mut buffer, result) = ready!(read.as_mut().poll(cx));
            this.reading = None;
            this.upload = Some(upload);
            // Completing the download cannot turn a genuine upload error into EOF.
            let length = result?;
            if length == 0 {
                this.upload_eof = true;
                return Poll::Ready(Ok(()));
            }
            this.first_upload_peer.get_or_init(|| {
                this.upload.as_ref().and_then(Upload::first_data_peer)
            });
            buffer.truncate(length);
            this.buffer = io::Cursor::new(buffer);
        }
        let count = output.remaining().min(self.buffer.remaining());
        if let Some(prefix) = self.buffer.chunk().get(..count) {
            output.put_slice(prefix);
            self.buffer.advance(count);
            self.boundary.consumed(count);
        }
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for XhttpStreamIo {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        input: &[u8],
    ) -> Poll<io::Result<usize>> {
        ready!(self.as_mut().poll_flush(cx))?;
        if input.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let Some(mut downlink) = self.downlink.take() else {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        };
        // Accept one bounded chunk. Flush waits for the original HTTP writer
        // or reliable actor, including when application code stops writing.
        let chunk_limit = self
            .preferred_write_chunk
            .filter(|&chunk| chunk > 0)
            .map_or(CHUNK_BYTES, |chunk| chunk.min(CHUNK_BYTES));
        let count = input.len().min(chunk_limit);
        let Some(prefix) = input.get(..count) else {
            self.downlink = Some(downlink);
            return Poll::Ready(Ok(0));
        };
        let bytes = Bytes::copy_from_slice(prefix);
        self.writing = Some(Box::pin(async move {
            let result = downlink.write(bytes).await;
            (Some(downlink), result)
        }));
        Poll::Ready(Ok(count))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if let Some(write) = self.writing.as_mut() {
            let (downlink, result) = ready!(write.as_mut().poll(cx));
            self.writing = None;
            self.downlink = downlink;
            return Poll::Ready(result);
        }
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        ready!(self.as_mut().poll_flush(cx))?;
        if let Some(downlink) = self.downlink.take() {
            self.writing = Some(Box::pin(async move { (None, downlink.finish().await) }));
        }
        ready!(self.as_mut().poll_flush(cx))?;
        self.boundary.release_download();
        Poll::Ready(Ok(()))
    }
}

impl Drop for XhttpStreamIo {
    fn drop(&mut self) {
        // This also covers a dequeued task cancelled before its first poll.
        self.boundary.reject_queued();
        self.boundary.finish();
        if let Some(control) = &self.legacy {
            control.cancel();
        }
    }
}
