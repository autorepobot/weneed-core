// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::future::poll_fn;
use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};

use http::header::TRANSFER_ENCODING;
use http::{HeaderMap, HeaderName, HeaderValue, Method, StatusCode, Version};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite};

use super::{
    DohFailure, DohHttpResponse, DohRequestProfile, DohResponseBody, DohSocketContext,
    MAX_DOH_RESPONSE_BYTES, PreparedDohEndpoint, build_request,
};
use crate::doh_h1_wire::{
    H1BodyFraming, H1ChunkDecoder, H1CodecError, H1CodecLimits, H1EncodedRequest, H1HeadDecode,
    H1Header, H1RequestToEncode, H1ResponseHead, decode_h1_response_head, encode_h1_request,
};

const REQUEST_LIMITS: H1CodecLimits =
    H1CodecLimits::new_clamped(32 * 1024, 512, MAX_DOH_RESPONSE_BYTES, 1024, 1024, 16);
const RESPONSE_LIMITS: H1CodecLimits =
    H1CodecLimits::new_clamped(16 * 1024, 512, MAX_DOH_RESPONSE_BYTES, 1024, 1024, 16);
const READ_BYTES: usize = 4096;

const _: () = {
    assert!(H1CodecLimits::new(32 * 1024, 512, MAX_DOH_RESPONSE_BYTES, 1024, 1024, 16).is_ok());
    assert!(H1CodecLimits::new(16 * 1024, 512, MAX_DOH_RESPONSE_BYTES, 1024, 1024, 16).is_ok());
};

/// Sends an encoded HTTP/1.1 `DoH` request over `stream` and reads the validated response.
///
/// # Errors
///
/// Returns [`DohFailure`] on transport I/O errors, timeout/cancellation, path-scope
/// invalidation, or malformed HTTP/1.1 framing or headers.
pub async fn exchange<I: AsyncRead + AsyncWrite + Unpin>(
    mut stream: I,
    mut request: &[u8],
    method: &Method,
    path: &DohSocketContext<'_>,
) -> Result<DohHttpResponse, DohFailure> {
    Box::pin(path.run(Box::pin(async {
        while !request.is_empty() {
            let count = scoped_io(path, |cx| Pin::new(&mut stream).poll_write(cx, request)).await?;
            if count == 0 {
                return Err(DohFailure::Tcp);
            }
            request = request.get(count..).ok_or(DohFailure::Tcp)?;
        }
        scoped_io(path, |cx| Pin::new(&mut stream).poll_flush(cx)).await?;
        Box::pin(read_response(&mut stream, method)).await
    })))
    .await?
}

async fn scoped_io<T>(
    path: &DohSocketContext<'_>,
    mut poll: impl FnMut(&mut Context<'_>) -> Poll<io::Result<T>>,
) -> Result<T, DohFailure> {
    poll_fn(|cx| match path.admit(|| poll(cx)) {
        Ok(ready) => ready.map(|result| result.map_err(|_| DohFailure::Tcp)),
        Err(failure) => Poll::Ready(Err(failure)),
    })
    .await
}

/// Encodes a `DoH` DNS wire query as a bounded HTTP/1.1 wire request.
///
/// # Errors
///
/// Returns [`DohFailure::LocalConstruction`] if request building or HTTP/1.1 wire encoding fails.
pub fn encode_request(
    endpoint: &PreparedDohEndpoint,
    profile: &DohRequestProfile,
    message: &[u8],
) -> Result<Vec<u8>, DohFailure> {
    let request = build_request(endpoint, message, Some(profile), Version::HTTP_11)?;
    let target = request
        .uri()
        .path_and_query()
        .ok_or(DohFailure::LocalConstruction)?;
    let authority = request
        .uri()
        .authority()
        .ok_or(DohFailure::LocalConstruction)?;
    let mut headers = request
        .headers()
        .iter()
        .map(|(name, value)| H1Header::new(name.as_str(), value.as_bytes()))
        .collect::<Result<Vec<_>, _>>()
        .map_err(|_| DohFailure::LocalConstruction)?;
    headers.push(
        H1Header::new("Connection", b"close".as_slice())
            .map_err(|_| DohFailure::LocalConstruction)?,
    );
    let body = if request.method() == Method::POST {
        message
    } else {
        &[]
    };
    encode_h1_request(
        H1RequestToEncode::new(
            request.method().as_str(),
            target.as_str(),
            authority.as_str(),
            &headers,
            body,
        ),
        REQUEST_LIMITS,
    )
    .map(H1EncodedRequest::into_bytes)
    .map_err(|_| DohFailure::LocalConstruction)
}

async fn read_response(
    socket: &mut (impl AsyncRead + Unpin),
    method: &Method,
) -> Result<DohHttpResponse, DohFailure> {
    let mut buffer = Vec::with_capacity(READ_BYTES);
    let mut block = [0; READ_BYTES];
    let mut interim_left = 8;
    let head = loop {
        match decode_h1_response_head(&buffer, method.as_str(), RESPONSE_LIMITS)
            .map_err(codec_failure)?
        {
            H1HeadDecode::Complete { head, consumed } => {
                buffer.drain(..consumed);
                if !(100..200).contains(&head.status()) {
                    break head;
                }
                if interim_left == 0 {
                    return Err(DohFailure::MalformedHttp);
                }
                interim_left -= 1;
            }
            H1HeadDecode::Incomplete => {
                let read = socket.read(&mut block).await.map_err(|_| DohFailure::Tcp)?;
                if read == 0 {
                    return Err(DohFailure::MalformedHttp);
                }
                buffer.extend_from_slice(block.get(..read).ok_or(DohFailure::Tcp)?);
            }
        }
    };
    let mut output = response_body(&head)?;
    match head.framing() {
        H1BodyFraming::None => {
            if !buffer.is_empty() {
                return Err(DohFailure::MalformedHttp);
            }
        }
        H1BodyFraming::ContentLength(length) => {
            output.append(&buffer)?;
            let mut remaining = length.saturating_sub(buffer.len());
            while remaining != 0 {
                let read = socket.read(&mut block).await.map_err(|_| DohFailure::Tcp)?;
                if read == 0 || read > remaining {
                    return Err(DohFailure::ContentLength);
                }
                output.append(block.get(..read).ok_or(DohFailure::Tcp)?)?;
                remaining -= read;
            }
        }
        H1BodyFraming::CloseDelimited => {
            output.append(&buffer)?;
            loop {
                let read = socket.read(&mut block).await.map_err(|_| DohFailure::Tcp)?;
                if read == 0 {
                    break;
                }
                output.append(block.get(..read).ok_or(DohFailure::Tcp)?)?;
            }
        }
        H1BodyFraming::Chunked => {
            let mut decoder = H1ChunkDecoder::new(RESPONSE_LIMITS);
            let mut chunk_bytes = Vec::with_capacity(READ_BYTES);
            loop {
                let progress = decoder
                    .decode(&buffer, &mut chunk_bytes)
                    .map_err(codec_failure)?;
                output.append(&chunk_bytes)?;
                chunk_bytes.clear();
                if progress.consumed() != buffer.len() {
                    return Err(DohFailure::MalformedHttp);
                }
                if progress.is_complete() {
                    if !decoder.trailers().is_empty() {
                        return Err(DohFailure::MalformedHttp);
                    }
                    break;
                }
                let read = socket.read(&mut block).await.map_err(|_| DohFailure::Tcp)?;
                if read == 0 {
                    return Err(DohFailure::MalformedHttp);
                }
                buffer.clear();
                buffer.extend_from_slice(block.get(..read).ok_or(DohFailure::Tcp)?);
            }
        }
    }
    output.finish()
}

fn response_body(head: &H1ResponseHead) -> Result<DohResponseBody, DohFailure> {
    let status = StatusCode::from_u16(head.status()).map_err(|_| DohFailure::MalformedHttp)?;
    let mut headers = HeaderMap::new();
    for header in head.headers() {
        let name = HeaderName::from_bytes(header.name().as_bytes())
            .map_err(|_| DohFailure::MalformedHttp)?;
        if name == TRANSFER_ENCODING && head.framing() == H1BodyFraming::Chunked {
            continue;
        }
        let value =
            HeaderValue::from_bytes(header.value()).map_err(|_| DohFailure::MalformedHttp)?;
        headers.append(name, value);
    }
    DohResponseBody::new(status, &headers, true)
}

const fn codec_failure(error: H1CodecError) -> DohFailure {
    match error {
        H1CodecError::BodyTooLarge => DohFailure::BodyTooLarge,
        _ => DohFailure::MalformedHttp,
    }
}
