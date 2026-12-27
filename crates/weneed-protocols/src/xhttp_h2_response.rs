// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! The receive half of one XHTTP download. Keep the outstanding bytes with
//! their H2 stream so that a short application read cannot credit its suffix.

use super::{PathLease, invalidated_path, map_h2_io_error};
use h2::client::ResponseFuture;
use http::StatusCode;
use std::future::Future;
use std::io;
use std::pin::Pin;
use std::task::{Context, Poll, ready};
use tokio::io::{AsyncRead, ReadBuf};
use weneed_stream_transport::h2_body::H2BodyReader;

#[cfg(test)]
#[path = "unit_tests/xhttp_body_consumption.rs"]
mod body_consumption;

enum ReadState {
    Headers(ResponseFuture),
    Body(H2BodyReader),
    End,
    Revoked,
    Failed(io::ErrorKind),
}

pub(super) struct ResponseReader {
    state: ReadState,
    path: Option<PathLease>,
    #[cfg(test)]
    pub(super) trailers: Option<http::HeaderMap>,
}

impl ResponseReader {
    #[cfg(test)]
    pub(super) fn new(response: ResponseFuture) -> Self {
        Self::with_path(response, None)
    }

    pub(super) fn with_path(response: ResponseFuture, path: Option<PathLease>) -> Self {
        Self {
            state: ReadState::Headers(response),
            path,
            #[cfg(test)]
            trailers: None,
        }
    }

    fn poll_response(
        &mut self,
        cx: &mut Context<'_>,
        output: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let path = self.path.as_ref();
        loop {
            match &mut self.state {
                ReadState::Headers(headers) => {
                    let response = ready!(Pin::new(headers).poll(cx))
                        .map_err(|error| map_h2_io_error(path, error))?;
                    if response.status() != StatusCode::OK {
                        return Poll::Ready(Err(io::Error::other(
                            weneed_transport_core::PacketSendError::BadStatus(
                                response.status().as_u16(),
                            ),
                        )));
                    }
                    self.state = ReadState::Body(H2BodyReader::new(response.into_body()));
                }
                ReadState::Body(body) => {
                    let count = ready!(body.poll_data(cx, output))
                        .map_err(|error| map_h2_io_error(path, error))?;
                    if count != 0 {
                        return Poll::Ready(Ok(()));
                    }
                    let trailers = ready!(body.poll_trailers(cx))
                        .map_err(|error| map_h2_io_error(path, error))?;
                    self.state = ReadState::End;
                    #[cfg(test)]
                    {
                        self.trailers = trailers;
                    }
                    #[cfg(not(test))]
                    drop(trailers);
                    return Poll::Ready(Ok(()));
                }
                ReadState::End => return Poll::Ready(Ok(())),
                ReadState::Revoked => return Poll::Ready(Err(invalidated_path())),
                ReadState::Failed(kind) => return Poll::Ready(Err((*kind).into())),
            }
        }
    }
}

impl AsyncRead for ResponseReader {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        output: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if output.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        let result = self.poll_response(cx, output);
        if let Poll::Ready(Err(error)) = &result {
            // Preserve the original error on first delivery. Every later read
            // must still report an error, including a typed path revocation.
            self.state = match error.get_ref() {
                Some(cause)
                    if cause.is::<crate::vless_raw_state::NetworkPathLeaseInvalidated>() =>
                {
                    ReadState::Revoked
                }
                _ => ReadState::Failed(error.kind()),
            };
        }
        result
    }
}
