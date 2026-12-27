// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Upload framing outlives a logical request reader. Only the HTTP suffix
//! may follow an observed protocol terminal, even when it arrives in pieces.

use super::{H1BodyFraming, H1ChunkDecoder, H1CodecError, H1DuplexIo, H1ServerConnectionEnd, ServerReadBudget, read_server_bytes};
use H1ServerConnectionEnd::IncompleteUpload;
use std::io::ErrorKind;
use std::sync::atomic::Ordering;
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt};
use tokio::time::{Instant, sleep_until};

const SUFFIX_LIMIT: Duration = Duration::from_secs(1);

fn upload_read_error(end: H1ServerConnectionEnd) -> H1ServerConnectionEnd {
    match end {
        H1ServerConnectionEnd::Io => IncompleteUpload(ErrorKind::Other),
        H1ServerConnectionEnd::Framing(_) => IncompleteUpload(ErrorKind::InvalidData),
        H1ServerConnectionEnd::MaxLifetime => IncompleteUpload(ErrorKind::TimedOut),
        other => other,
    }
}

async fn read_more(
    source: &mut (dyn AsyncRead + Unpin + Send),
    buffer: &mut Vec<u8>,
    bytes_read: &mut u64,
    context: &H1DuplexIo<'_>,
) -> Result<(), H1ServerConnectionEnd> {
    // Keep the read pinned. Only a genuine protocol EOF permits a pending
    // HTTP suffix. An abandoned reader has no more payload to acknowledge.
    let read = read_server_bytes(
        source,
        buffer,
        ServerReadBudget {
            deadline: context.deadline,
            timeout_end: H1ServerConnectionEnd::MaxLifetime,
            draining: None,
            forced: context.forced,
        },
        bytes_read,
        #[cfg(any(test, feature = "test-support"))]
        None,
    );
    tokio::pin!(read);
    let suffix = async {
        context.boundary.ended().await;
        let Some(ended) = context.boundary.protocol_end() else {
            return ErrorKind::ConnectionAborted;
        };
        sleep_until((ended + SUFFIX_LIMIT).min(Instant::from_std(context.deadline))).await;
        ErrorKind::TimedOut
    };
    let count = tokio::select! {
        biased;
        () = context.forced.cancelled() => return Err(H1ServerConnectionEnd::Cancelled),
        kind = suffix => return Err(IncompleteUpload(kind)),
        next = &mut read => next.map_err(upload_read_error)?,
    };
    if count == 0 {
        return Err(IncompleteUpload(ErrorKind::UnexpectedEof));
    }
    Ok(())
}

pub(in crate::xhttp_h1_server) async fn read_duplex_request(
    source: &mut (dyn AsyncRead + Unpin + Send),
    application: &mut (dyn AsyncWrite + Unpin + Send),
    buffer: &mut Vec<u8>,
    framing: H1BodyFraming,
    bytes_read: &mut u64,
    context: &H1DuplexIo<'_>,
    mut on_first_payload: Option<Box<dyn FnOnce() + Send>>,
) -> Result<u64, H1ServerConnectionEnd> {
    let mut remaining = match framing {
        H1BodyFraming::ContentLength(bytes) => bytes,
        H1BodyFraming::None | H1BodyFraming::Chunked => 0,
        H1BodyFraming::CloseDelimited => return Err(H1ServerConnectionEnd::Framing(
            H1CodecError::UnsupportedTransferEncoding,
        )),
    };
    let mut chunked = (framing == H1BodyFraming::Chunked)
        .then(|| H1ChunkDecoder::new_streaming(context.limits));
    let mut decoded = Vec::new();
    let mut submitted = 0_u64;
    loop {
        if context.forced.is_cancelled() {
            return Err(H1ServerConnectionEnd::Cancelled);
        }
        if context.boundary.protocol_end().is_some_and(|at| Instant::now() >= at + SUFFIX_LIMIT) {
            return Err(IncompleteUpload(ErrorKind::TimedOut));
        }
        decoded.clear();
        let (consumed, complete) = if let Some(decoder) = &mut chunked {
            let step = decoder.decode(buffer, &mut decoded)
                .map_err(|_| IncompleteUpload(ErrorKind::InvalidData))?;
            (step.consumed(), step.is_complete())
        } else {
            let consumed = remaining.min(buffer.len());
            decoded.extend_from_slice(buffer.get(..consumed).unwrap_or(buffer));
            remaining -= consumed;
            (consumed, remaining == 0)
        };
        buffer.drain(..consumed);
        if !decoded.is_empty() {
            // Even the first rejected write can represent multiple chunks.
            // Never acknowledge a rejected or partially admitted prefix.
            tokio::select! {
                biased;
                () = context.forced.cancelled() => return Err(H1ServerConnectionEnd::Cancelled),
                () = context.boundary.ended() => return Err(IncompleteUpload(ErrorKind::InvalidData)),
                result = application.write_all(&decoded) => {
                    result.map_err(|error| IncompleteUpload(error.kind()))?;
                }
            }
            submitted = submitted.checked_add(decoded.len() as u64)
                .ok_or(IncompleteUpload(ErrorKind::InvalidData))?;
            if let Some(cb) = on_first_payload.take() {
                cb();
            }
        }
        if context.boundary.discarded(submitted) {
            return Err(IncompleteUpload(ErrorKind::InvalidData));
        }
        if complete {
            // Dedicated duplex connections never admit a second request.
            if !buffer.is_empty() {
                return Err(IncompleteUpload(ErrorKind::InvalidData));
            }
            if let Some(finished) = context.upload_finished {
                finished.store(true, Ordering::Release);
            }
            application.shutdown().await.map_err(|error| IncompleteUpload(error.kind()))?;
            return Ok(submitted);
        }
        read_more(source, buffer, bytes_read, context).await?;
    }
}
