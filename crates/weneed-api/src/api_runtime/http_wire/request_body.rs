// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! A validated HTTP head determines framing before any payload is allocated.
//! Keep buffered bytes belonging to a subsequent request on the connection.

use std::time::Duration;

use http::StatusCode;
use tokio::io::{AsyncRead, AsyncReadExt};

use super::BodyFraming;

const MAX_CHUNK_LINE: usize = 4 * 1024;

#[derive(Clone, Copy)]
pub(in crate::api_runtime) enum BodyMode {
    Collect,
    Discard,
    EmptyOnly,
}

#[derive(Debug)]
pub(in crate::api_runtime) enum BodyReadError {
    Framing(StatusCode),
    UnexpectedContent,
}

impl From<StatusCode> for BodyReadError {
    fn from(value: StatusCode) -> Self {
        Self::Framing(value)
    }
}

pub(in crate::api_runtime) struct PendingBody {
    framing: BodyFraming,
    limit: usize,
}

impl PendingBody {
    pub(super) const fn new(framing: BodyFraming, limit: usize) -> Self {
        Self { framing, limit }
    }

    pub(in crate::api_runtime) fn is_empty(&self) -> bool {
        matches!(
            self.framing,
            BodyFraming::None | BodyFraming::ContentLength(0)
        )
    }

    pub(in crate::api_runtime) fn declares_content(&self) -> bool {
        matches!(self.framing, BodyFraming::ContentLength(n) if n > 0)
    }

    pub(in crate::api_runtime) async fn consume<T: AsyncRead + Unpin>(
        self,
        io: &mut T,
        prebuf: &mut Vec<u8>,
        mode: BodyMode,
        timeout: Duration,
    ) -> Result<Vec<u8>, BodyReadError> {
        let mut body = Vec::new();
        match self.framing {
            BodyFraming::None | BodyFraming::ContentLength(0) => {}
            BodyFraming::ContentLength(len) => {
                read_payload(io, prebuf, mode, &mut body, len, timeout).await?;
            }
            BodyFraming::Chunked => {
                let mut remaining = self.limit;
                loop {
                    let line = read_line(io, prebuf, timeout).await?;
                    let len = chunk_length(&line)?;
                    if len == 0 {
                        while !read_line(io, prebuf, timeout).await?.is_empty() {}
                        break;
                    }
                    remaining = remaining
                        .checked_sub(len)
                        .ok_or(StatusCode::PAYLOAD_TOO_LARGE)?;
                    read_payload(io, prebuf, mode, &mut body, len, timeout).await?;
                    let mut ending = [0; 2];
                    read_exact(io, prebuf, &mut ending, timeout).await?;
                    if ending != *b"\r\n" {
                        return Err(StatusCode::BAD_REQUEST.into());
                    }
                }
            }
        }
        Ok(body)
    }
}

fn chunk_length(line: &[u8]) -> Result<usize, StatusCode> {
    let text = std::str::from_utf8(line).map_err(|_| StatusCode::BAD_REQUEST)?;
    let hex = text.split(';').next().unwrap_or("").trim();
    if hex.is_empty() || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(StatusCode::BAD_REQUEST);
    }
    usize::from_str_radix(hex, 16).map_err(|_| StatusCode::PAYLOAD_TOO_LARGE)
}

async fn read_payload<T: AsyncRead + Unpin>(
    io: &mut T,
    prebuf: &mut Vec<u8>,
    mode: BodyMode,
    body: &mut Vec<u8>,
    len: usize,
    timeout: Duration,
) -> Result<(), BodyReadError> {
    match mode {
        BodyMode::EmptyOnly => return Err(BodyReadError::UnexpectedContent),
        BodyMode::Collect => {
            let start = body.len();
            let end = start
                .checked_add(len)
                .ok_or(StatusCode::PAYLOAD_TOO_LARGE)?;
            body.resize(end, 0);
            let tail = body.get_mut(start..).ok_or(StatusCode::BAD_REQUEST)?;
            read_exact(io, prebuf, tail, timeout).await?;
        }
        BodyMode::Discard => {
            let buffered = len.min(prebuf.len());
            prebuf.drain(..buffered);
            let mut remaining = len - buffered;
            // Bound an ignored request body by a single scratch block. Keep
            // the original timeout per payload, not a new one per block.
            if remaining > 0 {
                let discard = async {
                    let mut chunk = [0; 4096];
                    while remaining > 0 {
                        let take = remaining.min(chunk.len());
                        let n = io
                            .read(&mut chunk[..take])
                            .await
                            .map_err(|_| StatusCode::BAD_REQUEST)?;
                        if n == 0 {
                            return Err(StatusCode::BAD_REQUEST);
                        }
                        remaining -= n;
                    }
                    Ok(())
                };
                tokio::time::timeout(timeout, discard)
                    .await
                    .map_err(|_| StatusCode::REQUEST_TIMEOUT)??;
            }
        }
    }
    Ok(())
}

async fn read_exact<T: AsyncRead + Unpin>(
    io: &mut T,
    prebuf: &mut Vec<u8>,
    dst: &mut [u8],
    timeout: Duration,
) -> Result<(), StatusCode> {
    let take = dst.len().min(prebuf.len());
    let (prefix, rest) = dst.split_at_mut(take);
    prefix.copy_from_slice(&prebuf[..take]);
    prebuf.drain(..take);
    if !rest.is_empty() {
        tokio::time::timeout(timeout, io.read_exact(rest))
            .await
            .map_err(|_| StatusCode::REQUEST_TIMEOUT)?
            .map_err(|_| StatusCode::BAD_REQUEST)?;
    }
    Ok(())
}

async fn read_line<T: AsyncRead + Unpin>(
    io: &mut T,
    prebuf: &mut Vec<u8>,
    timeout: Duration,
) -> Result<Vec<u8>, StatusCode> {
    let mut scan = 0;
    loop {
        if let Some(at) = prebuf[scan..].windows(2).position(|pair| pair == b"\r\n") {
            let end = scan + at;
            if end > MAX_CHUNK_LINE {
                return Err(StatusCode::BAD_REQUEST);
            }
            let line = prebuf[..end].to_vec();
            prebuf.drain(..end + 2);
            return Ok(line);
        }
        let room = (MAX_CHUNK_LINE + 2).saturating_sub(prebuf.len());
        if room == 0 {
            return Err(StatusCode::BAD_REQUEST);
        }
        scan = prebuf.len().saturating_sub(1);
        let mut buf = [0; 1024];
        let take = room.min(buf.len());
        let n = tokio::time::timeout(timeout, io.read(&mut buf[..take]))
            .await
            .map_err(|_| StatusCode::REQUEST_TIMEOUT)?
            .map_err(|_| StatusCode::BAD_REQUEST)?;
        if n == 0 {
            return Err(StatusCode::BAD_REQUEST);
        }
        prebuf.extend_from_slice(&buf[..n]);
    }
}
