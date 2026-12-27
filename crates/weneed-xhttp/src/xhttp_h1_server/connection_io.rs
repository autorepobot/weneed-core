// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::{
    AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, CancellationToken, H1BodyFraming,
    H1ChunkDecoder, H1CodecError, H1CodecLimits, H1HeadDecode, H1ServerConnectionEnd,
    H1ServerPolicy, H1ServerRequest, H1ServerResponseStream, Instant, SERVER_IO_CHUNK_BYTES,
    SocketAddr, decode_h1_request_head, timeout,
};
#[cfg(all(test, feature = "transport-xhttp"))]
use super::io;
#[cfg(any(test, feature = "test-support"))]
use super::{ConnectionDiagnosticGuard, H1ServerConnectionDiagnosticPhase};
use super::accept_loop::{DynH1ServerHandler, H1ParsedServerRequest, H1ServerIo};

#[cfg(all(test, feature = "transport-xhttp"))]
#[path = "../unit_tests/xhttp_h1_upload_end.rs"]
mod upload_end_tests;

pub(super) struct H1ServerReadContext<'a> {
    pub(super) lifetime_deadline: Instant,
    pub(super) draining: &'a CancellationToken,
    pub(super) forced: &'a CancellationToken,
    pub(super) policy: H1ServerPolicy,
    pub(super) peer: Option<SocketAddr>,
    pub(super) endpoint: Option<&'a weneed_stream_transport::proxy_protocol::InboundEndpointContext>,
    #[cfg(feature = "transport-xhttp")]
    pub(super) effective_max_plaintext: Option<usize>,
    pub(super) bytes_read: &'a mut u64,
    #[cfg(any(test, feature = "test-support"))]
    pub(super) diagnostic: Option<&'a mut ConnectionDiagnosticGuard>,
}

pub(super) struct H1ActiveReadContext<'a> {
    pub(super) deadline: Instant,
    pub(super) timeout_end: H1ServerConnectionEnd,
    pub(super) forced: &'a CancellationToken,
    pub(super) limits: H1CodecLimits,
    pub(super) bytes_read: &'a mut u64,
    #[cfg(any(test, feature = "test-support"))]
    pub(super) diagnostic: Option<&'a mut ConnectionDiagnosticGuard>,
}

#[allow(
    clippy::too_many_lines,
    reason = "Optional phase observations follow the original request deadline and framing path"
)]
pub(super) async fn read_server_request(
    io: &mut (dyn AsyncRead + Unpin + Send),
    buffer: &mut Vec<u8>,
    last_used: Instant,
    context: &mut H1ServerReadContext<'_>,
    handler: &dyn DynH1ServerHandler,
) -> Result<Option<H1ParsedServerRequest>, H1ServerConnectionEnd> {
    #[cfg(not(feature = "transport-xhttp"))]
    let _ = handler;
    if buffer.is_empty() {
        #[cfg(any(test, feature = "test-support"))]
        if let Some(diagnostic) = context.diagnostic.as_deref_mut() {
            diagnostic.phase(H1ServerConnectionDiagnosticPhase::RequestIdleRead);
        }
        let idle_deadline = last_used
            .checked_add(context.policy.timeouts.idle)
            .map_or(context.lifetime_deadline, |deadline| {
                deadline.min(context.lifetime_deadline)
            });
        let timeout_end = if context.lifetime_deadline <= idle_deadline {
            H1ServerConnectionEnd::MaxLifetime
        } else {
            H1ServerConnectionEnd::IdleTimeout
        };
        let read = read_server_bytes(
            io,
            buffer,
            ServerReadBudget {
                deadline: idle_deadline,
                timeout_end,
                draining: Some(context.draining),
                forced: context.forced,
            },
            context.bytes_read,
            #[cfg(any(test, feature = "test-support"))]
            context.diagnostic.as_deref_mut(),
        )
        .await?;
        if read == 0 {
            return Ok(None);
        }
    }
    #[cfg(any(test, feature = "test-support"))]
    if let Some(diagnostic) = context.diagnostic.as_deref_mut() {
        diagnostic.phase(H1ServerConnectionDiagnosticPhase::RequestHeadRead);
    }
    let request_deadline = Instant::now()
        .checked_add(context.policy.timeouts.request)
        .map_or(context.lifetime_deadline, |deadline| {
            deadline.min(context.lifetime_deadline)
        });
    let timeout_end = if context.lifetime_deadline <= request_deadline {
        H1ServerConnectionEnd::MaxLifetime
    } else {
        H1ServerConnectionEnd::RequestTimeout
    };
    let (head, consumed) = loop {
        match decode_h1_request_head(buffer, context.policy.codec) {
            Ok(H1HeadDecode::Complete { head, consumed }) => break (head, consumed),
            Ok(H1HeadDecode::Incomplete) => {}
            Err(error) => return Err(H1ServerConnectionEnd::Framing(error)),
        }
        let read = read_server_bytes(
            io,
            buffer,
            ServerReadBudget {
                deadline: request_deadline,
                timeout_end,
                draining: None,
                forced: context.forced,
            },
            context.bytes_read,
            #[cfg(any(test, feature = "test-support"))]
            context.diagnostic.as_deref_mut(),
        )
        .await?;
        if read == 0 {
            return Err(H1ServerConnectionEnd::EarlyClose);
        }
    };
    buffer.drain(..consumed);
    #[cfg(any(test, feature = "test-support"))]
    if let Some(diagnostic) = context.diagnostic.as_deref_mut() {
        diagnostic.request_head(head.target());
        diagnostic.phase(H1ServerConnectionDiagnosticPhase::RequestBodyRead);
    }
    let keep_alive = head.keep_alive();
    let mut active = H1ActiveReadContext {
        deadline: request_deadline,
        timeout_end,
        forced: context.forced,
        limits: context.policy.codec,
        bytes_read: context.bytes_read,
        #[cfg(any(test, feature = "test-support"))]
        diagnostic: context.diagnostic.as_deref_mut(),
    };
    #[cfg(feature = "transport-xhttp")]
    let duplex = handler.dyn_open_duplex_from_endpoint(
        &head,
        context.peer,
        context.endpoint,
        context.effective_max_plaintext,
    );
    #[cfg(feature = "transport-xhttp")]
    let finite = duplex.is_none();
    #[cfg(not(feature = "transport-xhttp"))]
    let finite = true;
    let body = if finite {
        read_server_body(io, buffer, head.framing(), &mut active).await?
    } else {
        Vec::new()
    };
    Ok(Some(H1ParsedServerRequest {
        request: H1ServerRequest {
            head,
            body,
            peer: context.peer,
            endpoint: context.endpoint.cloned(),
        },
        keep_alive,
        deadline: request_deadline,
        timeout_end,
        #[cfg(feature = "transport-xhttp")]
        duplex,
    }))
}

pub(super) async fn read_server_body(
    io: &mut (dyn AsyncRead + Unpin + Send),
    buffer: &mut Vec<u8>,
    framing: H1BodyFraming,
    context: &mut H1ActiveReadContext<'_>,
) -> Result<Vec<u8>, H1ServerConnectionEnd> {
    match framing {
        H1BodyFraming::None => Ok(Vec::new()),
        H1BodyFraming::ContentLength(length) => {
            read_server_content_length(io, buffer, length, context).await
        }
        H1BodyFraming::Chunked => read_server_chunked(io, buffer, context).await,
        H1BodyFraming::CloseDelimited => Err(H1ServerConnectionEnd::Framing(
            H1CodecError::UnsupportedTransferEncoding,
        )),
    }
}

#[cfg(feature = "transport-xhttp")]
#[derive(Clone, Copy)]
pub(super) struct H1DuplexIo<'a> {
    pub(super) boundary: &'a crate::upload_boundary::UploadBoundary,
    pub(super) deadline: Instant,
    pub(super) forced: &'a CancellationToken,
    pub(super) limits: H1CodecLimits,
    pub(super) upload_finished: Option<&'a std::sync::atomic::AtomicBool>,
    pub(super) max_chunk_body: usize,
}

#[cfg(feature = "transport-xhttp")]
#[path = "request_body.rs"]
mod request_body;
#[cfg(feature = "transport-xhttp")]
pub(super) use request_body::read_duplex_request;

#[cfg(feature = "transport-xhttp")]
pub(super) async fn single_response<R: AsyncRead + Send + Unpin>(
    request: impl Future<Output = Result<(u64, R), H1ServerConnectionEnd>>,
    response: impl Future<Output = Result<(), H1ServerConnectionEnd>>,
    boundary: &crate::upload_boundary::UploadBoundary,
    tls_datagram_end: bool,
) -> Result<u64, H1ServerConnectionEnd> {
    tokio::pin!(request, response);
    // Poll the request first to install the framing gate before the
    // application can publish a terminal. Neither half waits on the other.
    let (submitted, mut source) = tokio::select! {
        biased;
        completed = &mut request => completed?,
        completed = &mut response => {
            completed?;
            return request.await.map(|(count, _)| count);
        }
    };
    let check_peer = async {
        if !boundary.datagram_terminal().await {
            return Ok(());
        }
        if boundary.discarded(submitted) {
            return Err(H1ServerConnectionEnd::IncompleteUpload(std::io::ErrorKind::InvalidData));
        }
        let mut extra = [0];
        match source.read(&mut extra).await {
            // This private transport policy requires a complete request,
            // consumed datagrams, and the separate TLS end notification.
            Ok(0) if tls_datagram_end => Err(H1ServerConnectionEnd::PeerClosed),
            // A plain write half-close does not withdraw the response.
            Ok(0) => Ok(()),
            Ok(_) => Err(H1ServerConnectionEnd::IncompleteUpload(std::io::ErrorKind::InvalidData)),
            Err(_) => Err(H1ServerConnectionEnd::StreamingAborted),
        }
    };
    tokio::select! {
        biased;
        completed = &mut response => completed?,
        peer = check_peer => match peer {
            Ok(()) => response.await?,
            Err(H1ServerConnectionEnd::PeerClosed) => {
                boundary.withdraw_download();
                return Err(H1ServerConnectionEnd::PeerClosed);
            }
            Err(error) => {
                boundary.abort_response();
                return Err(error);
            }
        },
    }
    Ok(submitted)
}

#[cfg(feature = "transport-xhttp")]
pub(super) async fn write_duplex_body(
    application: &mut (dyn AsyncRead + Unpin + Send),
    destination: &mut (dyn AsyncWrite + Unpin + Send),
    bytes_written: &mut u64,
    context: H1DuplexIo<'_>,
) -> Result<(), H1ServerConnectionEnd> {
    let chunk_cap = context.max_chunk_body.clamp(1, SERVER_IO_CHUNK_BYTES);
    let mut payload = vec![0_u8; chunk_cap];
    let mut wire = Vec::with_capacity(chunk_cap + 10);
    loop {
        let bytes = application
            .read(&mut payload)
            .await
            .map_err(|_| H1ServerConnectionEnd::StreamingAborted)?;
        if bytes == 0 {
            if context.upload_finished.is_some() {
                return Ok(());
            }
            context.boundary.before_download_end().await;
            if context.boundary.response_failed() {
                return Err(H1ServerConnectionEnd::StreamingAborted);
            }
        }
        wire.clear();
        let len_prefix = format!("{bytes:X}\r\n");
        wire.extend_from_slice(len_prefix.as_bytes());
        wire.extend_from_slice(payload.get(..bytes).unwrap_or(&payload));
        wire.extend_from_slice(b"\r\n");
        write_server_response(
            destination,
            &wire,
            context.deadline,
            H1ServerConnectionEnd::MaxLifetime,
            context.forced,
            bytes_written,
            #[cfg(any(test, feature = "test-support"))]
            None,
        )
        .await?;
        if bytes == 0 {
            return Ok(());
        }
    }
}

pub(super) async fn read_server_content_length(
    io: &mut (dyn AsyncRead + Unpin + Send),
    buffer: &mut Vec<u8>,
    length: usize,
    context: &mut H1ActiveReadContext<'_>,
) -> Result<Vec<u8>, H1ServerConnectionEnd> {
    let mut body = Vec::new();
    body.try_reserve(length)
        .map_err(|_| H1ServerConnectionEnd::Framing(H1CodecError::AllocationFailed))?;
    while body.len() < length {
        let needed = length - body.len();
        let take = needed.min(buffer.len());
        body.extend_from_slice(buffer.get(..take).unwrap_or(buffer));
        buffer.drain(..take);
        if body.len() == length {
            break;
        }
        let read = read_server_bytes(
            io,
            buffer,
            ServerReadBudget {
                deadline: context.deadline,
                timeout_end: context.timeout_end,
                draining: None,
                forced: context.forced,
            },
            context.bytes_read,
            #[cfg(any(test, feature = "test-support"))]
            context.diagnostic.as_deref_mut(),
        )
        .await?;
        if read == 0 {
            return Err(H1ServerConnectionEnd::EarlyClose);
        }
    }
    Ok(body)
}

pub(super) async fn read_server_chunked(
    io: &mut (dyn AsyncRead + Unpin + Send),
    buffer: &mut Vec<u8>,
    context: &mut H1ActiveReadContext<'_>,
) -> Result<Vec<u8>, H1ServerConnectionEnd> {
    let mut decoder = H1ChunkDecoder::new(context.limits);
    let mut body = Vec::new();
    loop {
        let progress = decoder
            .decode(buffer, &mut body)
            .map_err(H1ServerConnectionEnd::Framing)?;
        buffer.drain(..progress.consumed());
        if progress.is_complete() {
            return Ok(body);
        }
        let read = read_server_bytes(
            io,
            buffer,
            ServerReadBudget {
                deadline: context.deadline,
                timeout_end: context.timeout_end,
                draining: None,
                forced: context.forced,
            },
            context.bytes_read,
            #[cfg(any(test, feature = "test-support"))]
            context.diagnostic.as_deref_mut(),
        )
        .await?;
        if read == 0 {
            return Err(H1ServerConnectionEnd::EarlyClose);
        }
    }
}

pub(super) struct ServerReadBudget<'a> {
    pub(super) deadline: Instant,
    pub(super) timeout_end: H1ServerConnectionEnd,
    pub(super) draining: Option<&'a CancellationToken>,
    pub(super) forced: &'a CancellationToken,
}

pub(super) async fn read_server_bytes(
    io: &mut (dyn AsyncRead + Unpin + Send),
    buffer: &mut Vec<u8>,
    budget: ServerReadBudget<'_>,
    bytes_read: &mut u64,
    #[cfg(any(test, feature = "test-support"))] diagnostic: Option<
        &mut ConnectionDiagnosticGuard,
    >,
) -> Result<usize, H1ServerConnectionEnd> {
    let ServerReadBudget {
        deadline,
        timeout_end,
        draining,
        forced,
    } = budget;
    let remaining = deadline.saturating_duration_since(Instant::now());
    if remaining.is_zero() {
        return Err(timeout_end);
    }
    buffer
        .try_reserve(SERVER_IO_CHUNK_BYTES)
        .map_err(|_| H1ServerConnectionEnd::Framing(H1CodecError::AllocationFailed))?;
    let mut limited = (&mut *io).take(SERVER_IO_CHUNK_BYTES as u64);
    let read = limited.read_buf(buffer);
    let read = match draining {
        Some(draining) => {
            tokio::select! {
                () = forced.cancelled() => return Err(H1ServerConnectionEnd::Cancelled),
                () = draining.cancelled() => return Err(H1ServerConnectionEnd::Draining),
                result = timeout(remaining, read) => result,
            }
        }
        None => {
            tokio::select! {
                () = forced.cancelled() => return Err(H1ServerConnectionEnd::Cancelled),
                result = timeout(remaining, read) => result,
            }
        }
    };
    let read = read
        .map_err(|_| timeout_end)?
        .map_err(|_| H1ServerConnectionEnd::Io)?;
    *bytes_read = bytes_read.saturating_add(read as u64);
    #[cfg(any(test, feature = "test-support"))]
    if let Some(diagnostic) = diagnostic {
        diagnostic.read(read);
    }
    Ok(read)
}

pub(super) async fn write_server_response(
    io: &mut (dyn AsyncWrite + Unpin + Send),
    bytes: &[u8],
    deadline: Instant,
    timeout_end: H1ServerConnectionEnd,
    forced: &CancellationToken,
    bytes_written: &mut u64,
    #[cfg(any(test, feature = "test-support"))] diagnostic: Option<
        &mut ConnectionDiagnosticGuard,
    >,
) -> Result<(), H1ServerConnectionEnd> {
    write_server_bytes(
        io,
        bytes,
        deadline,
        timeout_end,
        forced,
        bytes_written,
        #[cfg(any(test, feature = "test-support"))]
        diagnostic,
    )
    .await?;
    flush_server_response(io, deadline, timeout_end, forced).await
}

#[allow(
    clippy::too_many_arguments,
    clippy::too_many_lines,
    reason = "Observe chunk and terminal write/flush boundaries while emitting each HTTP/1.1 chunk in one write"
)]
pub(super) async fn write_server_streaming_body(
    io: &mut dyn H1ServerIo,
    body: &mut H1ServerResponseStream,
    lifetime_deadline: Instant,
    forced: &CancellationToken,
    bytes_written: &mut u64,
    mut watch_peer: bool,
    max_chunk_body: Option<usize>,
    stream_shutdown: Option<&mut super::H1StreamShutdown>,
    #[cfg(any(test, feature = "test-support"))] mut diagnostic: Option<
        &mut ConnectionDiagnosticGuard,
    >,
) -> Result<(), H1ServerConnectionEnd> {
    let mut encoded_chunk = Vec::new();
    loop {
        #[cfg(any(test, feature = "test-support"))]
        if let Some(diagnostic) = diagnostic.as_deref_mut() {
            diagnostic.phase(H1ServerConnectionDiagnosticPhase::StreamWaitEvent);
        }
        let remaining = lifetime_deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(H1ServerConnectionEnd::MaxLifetime);
        }
        let next = timeout(remaining, async {
            // A streaming response dedicates this H1 connection to its body.
            // A FIN only ends the request direction. Stop polling that
            // direction once it ends, while still serving the response.
            if watch_peer {
                let mut unexpected = [0_u8; 1];
                tokio::select! {
                    result = body.next_chunk() => return result.map_err(|_| H1ServerConnectionEnd::StreamingAborted),
                    result = io.read(&mut unexpected) => match result {
                        Err(_) => return Err(H1ServerConnectionEnd::PeerClosed),
                        Ok(_) => watch_peer = false, // No further request on this dedicated socket.
                    },
                }
            }
            body.next_chunk()
                .await
                .map_err(|_| H1ServerConnectionEnd::StreamingAborted)
        });
        let next = tokio::select! {
            () = forced.cancelled() => return Err(H1ServerConnectionEnd::Cancelled),
            result = next => result,
        }
        .map_err(|_| H1ServerConnectionEnd::MaxLifetime)??;
        let Some(mut chunk) = next else {
            #[cfg(any(test, feature = "test-support"))]
            if let Some(diagnostic) = diagnostic.as_deref_mut() {
                diagnostic.finish_seen();
                diagnostic.phase(H1ServerConnectionDiagnosticPhase::ZeroChunkWrite);
            }
            write_server_bytes(
                io.as_write_mut(),
                b"0\r\n\r\n",
                lifetime_deadline,
                H1ServerConnectionEnd::MaxLifetime,
                forced,
                bytes_written,
                #[cfg(any(test, feature = "test-support"))]
                diagnostic.as_deref_mut(),
            )
            .await?;
            #[cfg(any(test, feature = "test-support"))]
            if let Some(diagnostic) = diagnostic.as_deref_mut() {
                diagnostic.zero_written();
                diagnostic.phase(H1ServerConnectionDiagnosticPhase::ZeroChunkFlush);
            }
            // Shutdown includes a flush. Do not release the streaming
            // response or its completion callback before that succeeds.
            let result = if let Some(shutdown) = stream_shutdown {
                shutdown.submit(io.as_write_mut(), lifetime_deadline, forced).await
            } else {
                flush_server_response(
                    io.as_write_mut(),
                    lifetime_deadline,
                    H1ServerConnectionEnd::MaxLifetime,
                    forced,
                ).await
            };
            #[cfg(any(test, feature = "test-support"))]
            if result.is_ok()
                && let Some(diagnostic) = diagnostic.as_deref_mut()
            {
                diagnostic.zero_flushed();
            }
            if result.is_ok() {
                body.response_flushed();
            }
            return result;
        };
        let bytes = chunk.bytes();
        if bytes.is_empty() {
            chunk.complete();
            continue;
        }
        let step = max_chunk_body.map_or(bytes.len(), |limit| limit.max(1));
        for slice in bytes.chunks(step) {
            let prefix = format!("{:X}\r\n", slice.len());
            encoded_chunk.clear();
            encoded_chunk.reserve(prefix.len() + slice.len() + 2);
            encoded_chunk.extend_from_slice(prefix.as_bytes());
            encoded_chunk.extend_from_slice(slice);
            encoded_chunk.extend_from_slice(b"\r\n");
            #[cfg(any(test, feature = "test-support"))]
            if let Some(diagnostic) = diagnostic.as_deref_mut() {
                diagnostic.phase(H1ServerConnectionDiagnosticPhase::ChunkPrefix);
                diagnostic.phase(H1ServerConnectionDiagnosticPhase::ChunkData);
                diagnostic.phase(H1ServerConnectionDiagnosticPhase::ChunkTerminator);
            }
            write_server_bytes(
                io.as_write_mut(),
                &encoded_chunk,
                lifetime_deadline,
                H1ServerConnectionEnd::MaxLifetime,
                forced,
                bytes_written,
                #[cfg(any(test, feature = "test-support"))]
                diagnostic.as_deref_mut(),
            )
            .await?;
            #[cfg(any(test, feature = "test-support"))]
            if let Some(diagnostic) = diagnostic.as_deref_mut() {
                diagnostic.phase(H1ServerConnectionDiagnosticPhase::ChunkFlush);
            }
            flush_server_response(
                io.as_write_mut(),
                lifetime_deadline,
                H1ServerConnectionEnd::MaxLifetime,
                forced,
            )
            .await?;
        }
        chunk.complete();
    }
}

pub(super) async fn write_server_bytes(
    io: &mut (dyn AsyncWrite + Unpin + Send),
    bytes: &[u8],
    deadline: Instant,
    timeout_end: H1ServerConnectionEnd,
    forced: &CancellationToken,
    bytes_written: &mut u64,
    #[cfg(any(test, feature = "test-support"))] mut diagnostic: Option<
        &mut ConnectionDiagnosticGuard,
    >,
) -> Result<(), H1ServerConnectionEnd> {
    let mut offset = 0_usize;
    while let Some(remaining_bytes) = bytes.get(offset..) {
        if remaining_bytes.is_empty() {
            break;
        }
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(timeout_end);
        }
        let written = tokio::select! {
            () = forced.cancelled() => return Err(H1ServerConnectionEnd::Cancelled),
            result = timeout(remaining, io.write(remaining_bytes)) => result,
        }
        .map_err(|_| timeout_end)?
        .map_err(|_| H1ServerConnectionEnd::Io)?;
        if written == 0 {
            return Err(H1ServerConnectionEnd::EarlyClose);
        }
        offset = offset.saturating_add(written);
        *bytes_written = bytes_written.saturating_add(written as u64);
        #[cfg(any(test, feature = "test-support"))]
        if let Some(diagnostic) = diagnostic.as_deref_mut() {
            diagnostic.written(written);
        }
    }
    Ok(())
}

pub(super) async fn flush_server_response(
    io: &mut (dyn AsyncWrite + Unpin + Send),
    deadline: Instant,
    timeout_end: H1ServerConnectionEnd,
    forced: &CancellationToken,
) -> Result<(), H1ServerConnectionEnd> {
    let remaining = deadline.saturating_duration_since(Instant::now());
    if remaining.is_zero() {
        return Err(timeout_end);
    }
    tokio::select! {
        () = forced.cancelled() => Err(H1ServerConnectionEnd::Cancelled),
        result = timeout(remaining, io.flush()) => {
            result
                .map_err(|_| timeout_end)?
                .map_err(|_| H1ServerConnectionEnd::Io)
        }
    }
}
