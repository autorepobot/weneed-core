// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Transfer HTTP payload in either direction, keeping framing out of live byte counts.

use std::io;
use std::sync::Arc;

use tokio::io::{AsyncWrite, AsyncWriteExt};

use super::admission::UploadAdmission;
use super::codec::{
    consume_chunk_trailers_from_socks, expect_crlf_from_socks, read_chunk_size_line_from_socks,
};
use super::session::HttpBodyFraming;
use super::tls_accept::MAX_REQUEST_BODY_BYTES;
use crate::native_socks_relay::AsyncPolicyMonitor;
use crate::native_socks_transport::{NativeSocksRead, NativeStreamingWrite};

pub(super) enum HttpBodyError {
    Read(io::Error),
    Write(io::Error),
    Cancelled(io::Error),
}

impl From<io::Error> for HttpBodyError {
    fn from(error: io::Error) -> Self {
        Self::Read(error)
    }
}

impl From<HttpBodyError> for io::Error {
    fn from(error: HttpBodyError) -> Self {
        match error {
            HttpBodyError::Read(error)
            | HttpBodyError::Write(error)
            | HttpBodyError::Cancelled(error) => error,
        }
    }
}

trait BodyWriter: Send {
    fn write_part<'a>(
        &'a mut self,
        data: &'a [u8],
    ) -> impl Future<Output = io::Result<usize>> + Send + 'a;
    fn flush_part(&mut self) -> impl Future<Output = io::Result<()>> + Send {
        std::future::ready(Ok(()))
    }
    fn frame_chunks(&self) -> bool {
        true
    }
}

impl<W: NativeStreamingWrite> BodyWriter for W {
    fn write_part<'a>(
        &'a mut self,
        data: &'a [u8],
    ) -> impl Future<Output = io::Result<usize>> + Send + 'a {
        self.write(data)
    }
}

struct ClientBody<'a, W> {
    io: &'a mut W,
    flush: bool,
    http11: bool,
}

impl<W: AsyncWrite + Unpin + Send> BodyWriter for ClientBody<'_, W> {
    async fn write_part<'a>(&'a mut self, data: &'a [u8]) -> io::Result<usize> {
        self.io.write(data).await
    }

    async fn flush_part(&mut self) -> io::Result<()> {
        if self.flush {
            self.io.flush().await?;
        }
        Ok(())
    }

    fn frame_chunks(&self) -> bool {
        self.http11
    }
}

pub(super) async fn write_head(
    writer: &mut impl NativeStreamingWrite,
    head: &[u8],
    admission: &UploadAdmission<'_>,
    policy: Option<&AsyncPolicyMonitor>,
    total: &mut u64,
) -> io::Result<()> {
    // Only a confirmed prefix refreshes idle, including after response EOF.
    // Header bytes contribute to exchange totals but never to live payload.
    write_body(writer, head, Some(admission), |n| {
        *total += n as u64;
        if let Some(monitor) = policy {
            monitor.record_activity();
        }
    })
    .await
    .map_err(Into::into)
}

fn check_upload(stop: Option<&UploadAdmission<'_>>) -> Result<(), HttpBodyError> {
    let Some(admission) = stop else { return Ok(()) };
    admission
        .check_session()
        .map_err(HttpBodyError::Cancelled)?;
    if admission.writes_stopped() {
        return Err(HttpBodyError::Write(io::ErrorKind::BrokenPipe.into()));
    }
    Ok(())
}

async fn write_body(
    writer: &mut impl BodyWriter,
    mut data: &[u8],
    stop: Option<&UploadAdmission<'_>>,
    mut account: impl FnMut(usize) + Send,
) -> Result<(), HttpBodyError> {
    while !data.is_empty() {
        // A pending carrier write keeps its owner. A short completion does
        // not authorize sending its suffix after the peer has rejected it.
        check_upload(stop)?;
        let n = writer
            .write_part(data)
            .await
            .map_err(HttpBodyError::Write)?;
        if n == 0 {
            return Err(HttpBodyError::Write(io::ErrorKind::WriteZero.into()));
        }
        data = data.get(n..).ok_or_else(|| {
            HttpBodyError::Write(io::Error::new(
                io::ErrorKind::InvalidData,
                "HTTP body write length exceeded slice",
            ))
        })?;
        account(n);
    }
    writer.flush_part().await.map_err(HttpBodyError::Write)
}

pub(super) struct BodyRelay<'a> {
    pub policy: Option<&'a Arc<AsyncPolicyMonitor>>,
    pub upload_stop: Option<&'a UploadAdmission<'a>>,
    pub total: &'a mut u64,
}

impl BodyRelay<'_> {
    fn account(&mut self, n: usize) {
        *self.total += n as u64;
        let Some(p) = self.policy else { return };
        p.record_activity();
        if self.upload_stop.is_some() {
            p.add_uplink_bytes(n as u64);
        } else {
            p.add_downlink_bytes(n as u64);
        }
    }

    pub(super) async fn upload(
        &mut self,
        reader: &mut impl NativeSocksRead,
        writer: &mut impl NativeStreamingWrite,
        prebuf: &mut Vec<u8>,
        framing: HttpBodyFraming,
    ) -> Result<(), HttpBodyError> {
        self.copy(reader, writer, prebuf, framing, false).await
    }

    pub(super) async fn download(
        &mut self,
        reader: &mut impl NativeSocksRead,
        client: &mut (impl AsyncWrite + Unpin + Send),
        prebuf: &mut Vec<u8>,
        framing: HttpBodyFraming,
        streaming: bool,
        http11: bool,
    ) -> io::Result<()> {
        let mut writer = ClientBody {
            io: client,
            flush: streaming,
            http11,
        };
        self.copy(reader, &mut writer, prebuf, framing, true)
            .await
            .map_err(Into::into)
    }

    async fn payload(
        &mut self,
        reader: &mut impl NativeSocksRead,
        writer: &mut impl BodyWriter,
        prebuf: &mut Vec<u8>,
        scratch: &mut Vec<u8>,
        mut remaining: Option<u64>,
    ) -> Result<(), HttpBodyError> {
        while remaining != Some(0) {
            check_upload(self.upload_stop)?;
            let limit = remaining.map_or(usize::MAX, |n| usize::try_from(n).unwrap_or(usize::MAX));
            let buffered = !prebuf.is_empty();
            let storage = if buffered {
                &mut *prebuf
            } else {
                if scratch.is_empty() {
                    let size = self.policy.map_or(16 * 1024, |p| p.relay_buffer_bytes());
                    scratch.resize(size.max(1), 0);
                }
                &mut *scratch
            };
            let take = storage.len().min(limit);
            let dst = storage
                .get_mut(..take)
                .ok_or_else(|| io::Error::from(io::ErrorKind::InvalidData))?;
            let n = if buffered {
                take
            } else {
                reader.read(dst).await?
            };
            match (n, remaining) {
                (0, None) => break,
                (0, Some(_)) => return Err(io::Error::from(io::ErrorKind::UnexpectedEof).into()),
                _ => {}
            }
            let chunk = dst
                .get(..n)
                .ok_or_else(|| io::Error::from(io::ErrorKind::InvalidData))?;
            write_body(writer, chunk, self.upload_stop, |n| self.account(n)).await?;
            if buffered {
                prebuf.drain(..n);
            }
            remaining = remaining.map(|left| left - n as u64);
        }
        Ok(())
    }

    async fn copy(
        &mut self,
        reader: &mut impl NativeSocksRead,
        writer: &mut impl BodyWriter,
        prebuf: &mut Vec<u8>,
        framing: HttpBodyFraming,
        close_delimited: bool,
    ) -> Result<(), HttpBodyError> {
        // Allocate at most one payload scratch buffer per direction, and
        // only when a body cannot be forwarded entirely from read-ahead.
        let mut scratch = Vec::new();
        match framing {
            HttpBodyFraming::None if close_delimited => {
                return self
                    .payload(reader, writer, prebuf, &mut scratch, None)
                    .await;
            }
            HttpBodyFraming::None => return Ok(()),
            HttpBodyFraming::ContentLength(n) => {
                return self
                    .payload(reader, writer, prebuf, &mut scratch, Some(n))
                    .await;
            }
            HttpBodyFraming::Chunked => {}
        }
        let frame = writer.frame_chunks();
        loop {
            check_upload(self.upload_stop)?;
            let size = read_chunk_size_line_from_socks(reader, prebuf).await?;
            if self.upload_stop.is_some() && size > MAX_REQUEST_BODY_BYTES {
                return Err(io::Error::new(io::ErrorKind::InvalidData, "chunk too large").into());
            }
            if size == 0 {
                break;
            }
            if frame {
                write_body(
                    writer,
                    format!("{size:x}\r\n").as_bytes(),
                    self.upload_stop,
                    |_| {},
                )
                .await?;
            }
            self.payload(reader, writer, prebuf, &mut scratch, Some(size))
                .await?;
            check_upload(self.upload_stop)?;
            expect_crlf_from_socks(reader, prebuf).await?;
            if frame {
                write_body(writer, b"\r\n", self.upload_stop, |_| {}).await?;
            }
        }
        consume_chunk_trailers_from_socks(reader, prebuf).await?;
        if frame {
            write_body(writer, b"0\r\n\r\n", self.upload_stop, |_| {}).await?;
        }
        Ok(())
    }
}
