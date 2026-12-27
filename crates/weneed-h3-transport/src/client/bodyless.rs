// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! The response on a bodyless request remains independent of an early
//! `STOP_SENDING` on the request direction (RFC 9114 sections 4.1 and 8).

use bytes::Bytes;
use h3::error::{Code, StreamError};

/// How the request direction ended. The response requires separate validation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BodylessRequestEnd {
    /// The final frame and FIN were accepted locally.
    Finished,
    /// The peer declined further request bytes after the headers.
    PeerStopped,
}

/// Finish a request that carries no DATA and whose HEADERS have already been sent.
/// The caller must still read and validate the response within its original deadline.
///
/// # Errors
/// Reports connection closure, explicit request or protocol errors, and local failures.
pub async fn finish_bodyless_request<S>(
    stream: &mut h3::client::RequestStream<S, Bytes>,
) -> Result<BodylessRequestEnd, StreamError>
where
    S: h3::quic::SendStream<Bytes>,
{
    // The first request can still write GREASE during finish. A stop on that
    // write says nothing about receipt or validity of the response headers.
    match stream.finish().await {
        Ok(()) => Ok(BodylessRequestEnd::Finished),
        Err(StreamError::RemoteTerminate { code, .. }) if no_error_or_unknown(code) => {
            Ok(BodylessRequestEnd::PeerStopped)
        }
        Err(error) => Err(error),
    }
}

fn no_error_or_unknown(code: Code) -> bool {
    // Unknown and reserved codes, including zero, have H3_NO_ERROR semantics.
    // Keep registered HTTP/3, QPACK and datagram failures visible.
    let http_errors = Code::H3_GENERAL_PROTOCOL_ERROR.value()..=Code::H3_VERSION_FALLBACK.value();
    let qpack_errors =
        Code::QPACK_DECOMPRESSION_FAILED.value()..=Code::QPACK_DECODER_STREAM_ERROR.value();
    code != Code::H3_DATAGRAM_ERROR
        && !http_errors.contains(&code.value())
        && !qpack_errors.contains(&code.value())
}
