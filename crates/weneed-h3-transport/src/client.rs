// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! H3 client: connection establishment, request exchange, and graceful shutdown.

use std::{future::poll_fn, net::SocketAddr, sync::Arc, time::Instant};

use bytes::{Buf, Bytes};
use http::{HeaderMap, Request, StatusCode};
use tokio::task::JoinHandle;

mod bodyless;
pub use bodyless::{BodylessRequestEnd, finish_bodyless_request};

use crate::{
    endpoint::{H3EndpointOwner, STEP_TIMEOUT, bounded, join_task_within},
    error::{H3Error, protocol_violation},
    task_runtime::{LiveCounts, LiveGuard},
    tls::ensure_h3_alpn,
};

/// Initializes HTTP/3 on an authenticated QUIC connection. Drive the returned
/// connection until it closes while request handles are in use.
///
/// # Errors
/// Returns an error for a different ALPN or failed HTTP/3 initialization.
pub async fn start_http3(
    connection: &quinn::Connection,
) -> Result<
    (
        h3::client::Connection<h3_quinn::Connection, Bytes>,
        h3::client::SendRequest<h3_quinn::OpenStreams, Bytes>,
    ),
    H3Error,
> {
    ensure_h3_alpn(connection)?;
    Ok(bounded(
        "client HTTP/3 setup",
        h3::client::new(h3_quinn::Connection::new(connection.clone())),
    )
    .await??)
}

/// A complete H3 response (status, headers, aggregated body; trailers are a protocol
/// violation, see [`recv_full_body`]).
#[derive(Debug)]
pub struct H3Response {
    /// Response status code.
    pub status: StatusCode,
    /// Response headers.
    pub headers: HeaderMap,
    /// Aggregated response body bytes.
    pub body: Vec<u8>,
}

/// A live client H3 connection (QUIC connection plus H3 control driver task).
pub struct H3ClientConnection {
    connection: quinn::Connection,
    send_request: h3::client::SendRequest<h3_quinn::OpenStreams, Bytes>,
    driver_task: JoinHandle<Result<(), H3Error>>,
    connection_guard: LiveGuard,
}

impl H3ClientConnection {
    /// Establishes a QUIC connection and initializes H3; the driver task runs under ownership accounting.
    ///
    /// # Errors
    ///
    /// Returns an error if connect, handshake, or H3 setup fails, or if ALPN is not `h3`.
    pub async fn connect(
        owner: &H3EndpointOwner,
        server: SocketAddr,
        server_name: &str,
        counts: &Arc<LiveCounts>,
    ) -> Result<Self, H3Error> {
        let connection = bounded(
            "client QUIC connect",
            owner.endpoint().connect(server, server_name)?.into_future(),
        )
        .await??;
        let connection_guard = LiveCounts::guard(&counts.connections);
        let (mut driver, send_request) = start_http3(&connection).await?;

        let driver_task_guard = LiveCounts::guard(&counts.tasks);
        let driver_task: JoinHandle<Result<(), H3Error>> = tokio::spawn(async move {
            let _task_guard = driver_task_guard;
            let close = poll_fn(|context| driver.poll_close(context)).await;
            if close.is_h3_no_error() {
                Ok(())
            } else {
                Err(H3Error::H3Connection(close))
            }
        });

        Ok(Self {
            connection,
            send_request,
            driver_task,
            connection_guard,
        })
    }

    /// Peer socket address (used for reciprocity assertions).
    #[must_use]
    pub fn remote_address(&self) -> SocketAddr {
        self.connection.remote_address()
    }

    /// Connection close reason (`Some` once either side has closed; `None` while the parent is healthy).
    /// Used by the H3 packet parent pool as the reuse predicate.
    #[must_use]
    pub fn close_reason(&self) -> Option<quinn::ConnectionError> {
        self.connection.close_reason()
    }

    /// Borrows the underlying QUIC connection (for parent identity and health assertions).
    #[must_use]
    pub fn connection(&self) -> &quinn::Connection {
        &self.connection
    }

    /// Clones a request-sender handle (one per parent lease for independent `&mut` use).
    #[must_use]
    pub fn send_request_handle(&self) -> h3::client::SendRequest<h3_quinn::OpenStreams, Bytes> {
        self.send_request.clone()
    }

    /// Immediately closes the connection at the QUIC layer (bypassing graceful H3 shutdown;
    /// used for fault injection and physical-loss simulation).
    pub fn close_abrupt(&self, error_code: u32, reason: &[u8]) {
        self.connection.close(error_code.into(), reason);
    }

    /// Sends one POST request and reads the full response (both stream directions complete).
    ///
    /// # Errors
    ///
    /// Returns an error if sending HEADERS/DATA/finish or reading the response fails or times out.
    pub async fn post(
        &mut self,
        request: Request<()>,
        body: Bytes,
        counts: &Arc<LiveCounts>,
    ) -> Result<H3Response, H3Error> {
        let _request_guard = LiveCounts::guard(&counts.requests);
        let mut stream = bounded(
            "client request HEADERS",
            self.send_request.send_request(request),
        )
        .await??;
        bounded("client request DATA", stream.send_data(body)).await??;
        bounded("client request finish", stream.finish()).await??;

        let response = bounded("client response HEADERS", stream.recv_response()).await??;
        let body = recv_full_body(&mut stream).await?;
        drop(stream);
        Ok(H3Response {
            status: response.status(),
            headers: response.headers().clone(),
            body,
        })
    }

    /// Graceful shutdown: drops `SendRequest` (triggering H3 GOAWAY/close), joins
    /// the driver task, and releases the connection guard.
    ///
    /// # Errors
    ///
    /// Returns an error if joining the driver task fails.
    pub async fn close(self) -> Result<(), H3Error> {
        self.close_until(Instant::now() + STEP_TIMEOUT).await
    }

    /// Joins the H3 driver within both its original step budget and a shared
    /// absolute endpoint deadline. Timed-out work is aborted and joined.
    ///
    /// # Errors
    ///
    /// Returns the driver error even after connection and guard ownership is released.
    pub async fn close_until(self, deadline: Instant) -> Result<(), H3Error> {
        let Self {
            connection,
            send_request,
            driver_task,
            connection_guard,
        } = self;
        drop(send_request);
        let budget = deadline
            .saturating_duration_since(Instant::now())
            .min(STEP_TIMEOUT);
        let result = join_task_within("client HTTP/3 driver", driver_task, budget).await;
        drop(connection);
        drop(connection_guard);
        result
    }
}

/// Aggregates all DATA frames from a client response stream; any trailers are a protocol violation.
///
/// # Errors
///
/// Returns an error if reading DATA/trailers fails or non-empty trailers are received.
pub async fn recv_full_body<S>(
    stream: &mut h3::client::RequestStream<S, Bytes>,
) -> Result<Vec<u8>, H3Error>
where
    S: h3::quic::RecvStream,
{
    let mut body = Vec::new();
    loop {
        let chunk = bounded("stream DATA", stream.recv_data()).await??;
        let Some(chunk) = chunk else { break };
        append_buf(&mut body, chunk);
    }
    let trailers = bounded("stream trailers", stream.recv_trailers()).await??;
    if trailers.is_some() {
        return Err(protocol_violation("unexpected trailers"));
    }
    Ok(body)
}

fn append_buf(output: &mut Vec<u8>, mut input: impl Buf) {
    while input.has_remaining() {
        let bytes = input.chunk();
        output.extend_from_slice(bytes);
        let consumed = bytes.len();
        input.advance(consumed);
    }
}
