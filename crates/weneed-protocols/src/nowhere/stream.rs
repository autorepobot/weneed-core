// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Outbound `RawUploadReady` stream adapter for Nowhere (`NW3`) TCP flows.
//!
//! For `NowhereCarrier::Tls`, `finish_upload_boxed` calls `shutdown()` to send and
//! flush TLS `close_notify` (plus TCP FIN) immediately and returns
//! [`VlessRawUploadEnd::TlsCloseNotifyFlushed`] without blocking on peer `close_notify`.
//! For `NowhereCarrier::Quic`, `shutdown()` finishes the QUIC send stream (`FIN`) and
//! returns [`VlessRawUploadEnd::RequestTerminalFlushed`].

use std::any::Any;
use std::io;
use std::time::Instant;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use weneed_config_adapter::NowhereCarrier;
use weneed_reality_server_flight::CancellationToken;

use crate::hooks::{
    BoxedNativeRead, BoxedNativeWrite, DynNativeRead, DynNativeWrite, ExternalUploadReady,
};
use crate::native_socks_transport::NativeFuture;
use crate::socks_raw_async_session::{RawUploadReady, StreamOperation};
use crate::vless_raw_io::VlessRawUploadEnd;

struct ReadyStream {
    read: BoxedNativeRead,
    write: BoxedNativeWrite,
    lease_id: Option<u64>,
}

struct StreamReader<R, G> {
    inner: R,
    abort: CancellationToken,
    _guard: G,
}

struct StreamWriter<W, G> {
    inner: W,
    abort: CancellationToken,
    carrier: NowhereCarrier,
    finished: Option<VlessRawUploadEnd>,
    _guard: G,
}

pub(super) fn ready(
    read: impl AsyncRead + Unpin + Send + 'static,
    write: impl AsyncWrite + Unpin + Send + 'static,
    lease_id: Option<u64>,
    carrier: NowhereCarrier,
    guard: impl Clone + Send + 'static,
) -> RawUploadReady {
    ready_with_abort(
        read,
        write,
        lease_id,
        carrier,
        guard,
        CancellationToken::new(),
    )
}

pub(in crate::nowhere) fn ready_with_abort(
    read: impl AsyncRead + Unpin + Send + 'static,
    write: impl AsyncWrite + Unpin + Send + 'static,
    lease_id: Option<u64>,
    carrier: NowhereCarrier,
    guard: impl Clone + Send + 'static,
    abort: CancellationToken,
) -> RawUploadReady {
    RawUploadReady::External(Box::new(ReadyStream {
        read: BoxedNativeRead(Box::new(StreamReader {
            inner: read,
            abort: abort.clone(),
            _guard: guard.clone(),
        })),
        write: BoxedNativeWrite(Box::new(StreamWriter {
            inner: write,
            abort,
            carrier,
            finished: None,
            _guard: guard,
        })),
        lease_id,
    }))
}

impl<R: AsyncRead + Unpin + Send + 'static, G: Send + 'static> DynNativeRead
    for StreamReader<R, G>
{
    fn read_boxed<'a>(&'a mut self, output: &'a mut [u8]) -> NativeFuture<'a, io::Result<usize>> {
        Box::pin(async move {
            tokio::select! {
                biased;
                () = self.abort.cancelled() => Err(io::ErrorKind::ConnectionAborted.into()),
                result = self.inner.read(output) => result,
            }
        })
    }
}

impl<W: AsyncWrite + Unpin, G> StreamWriter<W, G> {
    async fn finish(&mut self) -> io::Result<VlessRawUploadEnd> {
        if let Some(end) = self.finished {
            return Ok(end);
        }
        tokio::select! {
            biased;
            () = self.abort.cancelled() => return Err(io::ErrorKind::ConnectionAborted.into()),
            result = self.inner.shutdown() => result?,
        }
        let at = Instant::now();
        let end = match self.carrier {
            NowhereCarrier::Tls => VlessRawUploadEnd::TlsCloseNotifyFlushed { at },
            NowhereCarrier::Quic => VlessRawUploadEnd::RequestTerminalFlushed { at },
        };
        self.finished = Some(end);
        Ok(end)
    }
}

impl<W: AsyncWrite + Unpin + Send + 'static, G: Send + 'static> DynNativeWrite
    for StreamWriter<W, G>
{
    fn session_id(&self) -> Option<&str> {
        None
    }

    fn write_boxed<'a>(&'a mut self, data: &'a [u8]) -> NativeFuture<'a, io::Result<usize>> {
        Box::pin(async move {
            tokio::select! {
                biased;
                () = self.abort.cancelled() => Err(io::ErrorKind::ConnectionAborted.into()),
                result = self.inner.write(data) => result,
            }
        })
    }

    fn close_session_boxed(&mut self) -> NativeFuture<'_, io::Result<()>> {
        Box::pin(async move { self.finish().await.map(drop) })
    }

    fn abort_session(&self) {
        self.abort.cancel();
    }

    fn finish_upload_boxed(&mut self) -> NativeFuture<'_, io::Result<VlessRawUploadEnd>> {
        Box::pin(self.finish())
    }
}

impl ExternalUploadReady for ReadyStream {
    fn network_lease_id(&self) -> Option<u64> {
        self.lease_id
    }

    fn transfer<'a>(&'a mut self, op: StreamOperation<'a>) -> NativeFuture<'a, io::Result<usize>> {
        Box::pin(op.execute(&mut self.read, &mut self.write))
    }

    fn into_split_boxed(self: Box<Self>) -> (BoxedNativeRead, BoxedNativeWrite) {
        (self.read, self.write)
    }

    fn into_any(self: Box<Self>) -> Box<dyn Any + Send> {
        self
    }

    fn abort_session(&self) {
        self.write.0.abort_session();
    }
}
