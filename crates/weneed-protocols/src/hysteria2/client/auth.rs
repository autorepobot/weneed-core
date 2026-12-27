// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! The Hysteria 2 authentication POST carries credentials in its headers only.

use super::{Kind, Phase, VlessRawFailure, failure};
use crate::hysteria2::protocol::{
    AUTH_RESPONSE_STATUS, CLOSE_ERR_CODE_OK, HEADER_AUTH, HEADER_CC_RX, HEADER_PADDING,
    random_padding_ascii,
};
use bytes::{Buf, Bytes};
use http::{Request, Response};
use weneed_h3_transport::{client::finish_bodyless_request, h3, h3_quinn};

mod content_length;
use content_length::{ContentLength, InvalidLength};

type AuthStream = h3::client::RequestStream<h3_quinn::BidiStream<Bytes>, Bytes>;

fn request(password: &str, receive_rate: u64) -> Result<Request<()>, VlessRawFailure> {
    Request::builder()
        .method("POST")
        .uri("https://hysteria/auth")
        .header(HEADER_AUTH, password)
        .header(HEADER_CC_RX, receive_rate.to_string())
        .header(HEADER_PADDING, random_padding_ascii(64, 256))
        .body(())
        .map_err(|_| failure(Phase::Authentication, Kind::Internal))
}

fn stream_error(_: h3::error::StreamError) -> VlessRawFailure {
    failure(Phase::Authentication, Kind::Internal)
}

pub(super) async fn exchange(
    sender: &mut h3::client::SendRequest<h3_quinn::OpenStreams, Bytes>,
    connection: &quinn::Connection,
    password: &str,
    receive_rate: u64,
) -> Result<Response<()>, VlessRawFailure> {
    let stream = sender
        .send_request(request(password, receive_rate)?)
        .await
        .map_err(stream_error)?;
    response(stream, connection).await
}

async fn response(
    mut stream: AuthStream,
    connection: &quinn::Connection,
) -> Result<Response<()>, VlessRawFailure> {
    finish_bodyless_request(&mut stream)
        .await
        .map_err(stream_error)?;
    let head = stream.recv_response().await.map_err(stream_error)?;
    if head.status().as_u16() != AUTH_RESPONSE_STATUS {
        connection.close(CLOSE_ERR_CODE_OK.into(), b"auth failed");
        return Err(failure(Phase::Authentication, Kind::Authentication));
    }
    // Both ordinary and early responses must complete inside the same outer
    // handshake deadline. A stopped request cannot relax response framing.
    let mut length = ContentLength::from_headers(head.headers())
        .map_err(|error| malformed_response(&mut stream, error))?;
    while let Some(chunk) = stream.recv_data().await.map_err(stream_error)? {
        let size = chunk.remaining();
        drop(chunk);
        length
            .record(size)
            .map_err(|error| malformed_response(&mut stream, error))?;
        tokio::task::consume_budget().await;
    }
    let trailers = stream.recv_trailers().await.map_err(stream_error)?;
    length
        .finish(trailers.as_ref())
        .map_err(|error| malformed_response(&mut stream, error))?;
    Ok(head)
}

fn malformed_response(stream: &mut AuthStream, _: InvalidLength) -> VlessRawFailure {
    stream.stop_sending(h3::error::Code::H3_MESSAGE_ERROR);
    failure(
        Phase::Authentication,
        Kind::Io(std::io::ErrorKind::InvalidData),
    )
}

#[cfg(test)]
mod early_response_tests;
