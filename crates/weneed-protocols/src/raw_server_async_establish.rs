// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Bounded incremental VLESS request-header read for the raw async server.
//! The buffer is filled through the runtime with the single absolute
//! establishment deadline and whole-server cancellation on every read; the
//! existing sync `decode_request` parser runs on a `&[u8]` cursor, so there
//! is exactly one header parser and pipelined body bytes after the header
//! become the uplink initial payload (design §3.4).

use std::io;
use std::net::TcpStream;
use std::time::Instant;

use weneed_reality_server_flight::CancellationToken;
use tokio::io::{AsyncRead, AsyncReadExt};
use weneed_routing_core::{AddressSelector, Dialer, Resolver};

use crate::AcceptedVlessInbound;
use crate::plain_vless_tcp::{PlainVlessTcpServiceError, VlessTcpService};
use crate::raw_server_async_session::select_establishment;

/// Hard bound for one VLESS request header (protocol maximum is far below;
/// this is defense in depth, design §5.6).
const HEADER_READ_BOUND_BYTES: usize = 4 * 1024;
const HEADER_READ_CHUNK_BYTES: usize = 1024;

/// One authenticated request whose response has not been sent, plus any
/// body bytes already read alongside the header.
pub struct AcceptedRequest<IO> {
    pub accepted: AcceptedVlessInbound<IO>,
    pub uplink_prefix: Vec<u8>,
}

/// Header-phase failure classification boundary for the session owner.
#[derive(Debug)]
pub enum RawAcceptError {
    /// The transport ended before a complete header arrived (plain TCP FIN,
    /// or TLS `close_notify` which the TLS session additionally counts).
    CleanEof,
    /// Cancellation, deadline or a real I/O failure while filling the buffer.
    Io(io::Error),
    /// Wire, authentication or validation failure from the sync service path.
    Vless(PlainVlessTcpServiceError),
}

/// Reads and authenticates one VLESS request. The returned stream ownership
/// error tuple from `accept_buffered` keeps the socket alive across retries.
///
/// # Errors
/// Returns [`RawAcceptError`] on EOF, I/O, deadline, cancellation, or VLESS validation failure.
pub async fn read_and_accept<R, D, S, IO>(
    stream: IO,
    service: &VlessTcpService<R, D, S>,
    deadline: Option<Instant>,
    cancellation: &CancellationToken,
) -> Result<AcceptedRequest<IO>, RawAcceptError>
where
    R: Resolver,
    D: Dialer<Connection = TcpStream>,
    S: AddressSelector,
    IO: AsyncRead + Unpin,
{
    read_and_accept_stream(stream, service, deadline, cancellation, false).await
}

/// Reads and authenticates one VLESS request, optionally permitting UDP commands.
///
/// # Errors
/// Returns [`RawAcceptError`] on EOF, I/O, deadline, cancellation, or VLESS validation failure.
pub async fn read_and_accept_stream<R, D, S, IO>(
    stream: IO,
    service: &VlessTcpService<R, D, S>,
    deadline: Option<Instant>,
    cancellation: &CancellationToken,
    allow_udp: bool,
) -> Result<AcceptedRequest<IO>, RawAcceptError>
where
    R: Resolver,
    D: Dialer<Connection = TcpStream>,
    S: AddressSelector,
    IO: AsyncRead + Unpin,
{
    read_and_accept_with(stream, deadline, cancellation, |stream, bytes| {
        service.accept_buffered(stream, bytes, allow_udp)
    })
    .await
}

/// Incrementally buffers bytes from `stream` until `accept` completes or fails.
///
/// # Errors
/// Returns [`RawAcceptError`] on header bound overflow, EOF, I/O/cancellation/deadline, or parser error.
pub async fn read_and_accept_with<IO: AsyncRead + Unpin>(
    mut stream: IO,
    deadline: Option<Instant>,
    cancellation: &CancellationToken,
    mut accept: impl FnMut(
        IO,
        &mut &[u8],
    ) -> Result<AcceptedVlessInbound<IO>, (PlainVlessTcpServiceError, IO)>,
) -> Result<AcceptedRequest<IO>, RawAcceptError> {
    let mut buffered: Vec<u8> = Vec::with_capacity(HEADER_READ_CHUNK_BYTES);
    let mut chunk = [0_u8; HEADER_READ_CHUNK_BYTES];
    loop {
        {
            let mut cursor: &[u8] = &buffered;
            match accept(stream, &mut cursor) {
                Ok(accepted) => {
                    let consumed = buffered.len() - cursor.len();
                    let mut uplink_prefix = buffered;
                    uplink_prefix.drain(..consumed);
                    return Ok(AcceptedRequest {
                        accepted,
                        uplink_prefix,
                    });
                }
                Err((error, returned)) => {
                    stream = returned;
                    if !is_incomplete_header(&error) {
                        return Err(RawAcceptError::Vless(error));
                    }
                }
            }
        }
        if buffered.len() >= HEADER_READ_BOUND_BYTES {
            return Err(RawAcceptError::Io(io::Error::new(
                io::ErrorKind::InvalidData,
                "VLESS request header exceeds the async read bound",
            )));
        }
        let read = select_establishment(stream.read(&mut chunk), deadline, cancellation)
            .await
            .map_err(RawAcceptError::Io)?;
        if read == 0 {
            return Err(RawAcceptError::CleanEof);
        }
        let Some(bytes) = chunk.get(..read) else {
            return Err(RawAcceptError::Io(io::Error::new(
                io::ErrorKind::InvalidData,
                "VLESS header read count exceeded chunk buffer",
            )));
        };
        buffered.extend_from_slice(bytes);
    }
}

/// An incomplete header is exactly the parser's truncated-input outcome: an
/// `UnexpectedEof` io error anywhere in the source chain (`WireError::Io`
/// through `SessionError`/`VlessRuntimeError`/`PlainVlessTcpServiceError`).
pub fn is_incomplete_header(error: &(dyn std::error::Error + 'static)) -> bool {
    let mut source = Some(error);
    while let Some(error) = source {
        if let Some(io) = error.downcast_ref::<io::Error>()
            && io.kind() == io::ErrorKind::UnexpectedEof
        {
            return true;
        }
        source = error.source();
    }
    false
}
