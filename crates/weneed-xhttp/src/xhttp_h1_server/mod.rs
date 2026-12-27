// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::error::Error;
use std::fmt;
use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::sync::mpsc as std_mpsc;
use std::sync::{Arc, Mutex, MutexGuard};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use bytes::Bytes;
use weneed_reality_server_flight::CancellationToken;
use rustls::ServerConfig;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::runtime::{Builder, Handle};
use tokio::sync::mpsc;
use tokio::task::{JoinError, JoinSet};
use tokio::time::timeout;

use weneed_stream_transport::http1::{
    H1BodyFraming, H1ChunkDecoder, H1CodecError, H1CodecLimits, H1HeadDecode, H1Header,
    H1RequestHead, H1ResponseToEncode, H1StreamingResponseToEncode, decode_h1_request_head,
    encode_h1_response, encode_h1_streaming_response_head,
};

#[cfg(any(test, feature = "test-support"))]
#[path = "../xhttp_h1_server_connection_diagnostics.rs"]
mod connection_diagnostics;
#[cfg(any(test, feature = "test-support"))]
use connection_diagnostics::ConnectionDiagnosticGuard;
#[cfg(any(test, feature = "test-support"))]
pub use connection_diagnostics::{
    H1_SERVER_CONNECTION_DIAGNOSTIC_MAX_EVENTS, H1_SERVER_CONNECTION_DIAGNOSTIC_MAX_TARGET_BYTES,
    H1ServerCancellationState, H1ServerChunkedCompletion, H1ServerConnectionDiagnostic,
    H1ServerConnectionDiagnosticPhase, H1ServerConnectionDiagnosticReport,
    H1ServerConnectionDiagnostics,
};

const DEFAULT_MAX_CONNECTIONS: usize = 128;
const DEFAULT_MAX_REQUESTS_PER_CONNECTION: usize = 1_024;
const DEFAULT_IDLE_TIMEOUT: Duration = Duration::from_mins(1);
const DEFAULT_REQUEST_TIMEOUT: Duration = Duration::from_secs(30);
const DEFAULT_MAX_LIFETIME: Duration = Duration::from_mins(5);
const DEFAULT_DRAIN_TIMEOUT: Duration = Duration::from_secs(5);
const DEFAULT_FORCE_ABORT_TIMEOUT: Duration = Duration::from_secs(1);
const DEFAULT_REPORT_THRESHOLD: Duration = Duration::from_secs(5);
const SERVER_IO_CHUNK_BYTES: usize = 16 * 1_024;
const HTTP1_ALPN: &[u8] = b"http/1.1";

/// Returns the maximum HTTP/1.1 chunked body payload size whose encoded chunk
/// (`<HEX_LEN>\r\n<body>\r\n`) fits within `max_plaintext` bytes.
#[must_use]
pub const fn max_h1_chunk_body_for_record(max_plaintext: usize) -> usize {
    if max_plaintext <= 5 {
        return 1;
    }
    let mut overhead = 5_usize;
    let mut max_for_overhead = 0xF_usize;
    while max_plaintext.saturating_sub(overhead) > max_for_overhead {
        overhead += 1;
        max_for_overhead = max_for_overhead.saturating_mul(16).saturating_add(0xF);
        if max_for_overhead == usize::MAX {
            break;
        }
    }
    let body = max_plaintext.saturating_sub(overhead);
    if body == 0 {
        1
    } else {
        body
    }
}


mod types_and_policy;
mod endpoint;
mod accept_loop;
mod connection_io;
pub(crate) use types_and_policy::StreamEnd;


pub use types_and_policy::{H1ServerTimeouts, H1ServerTimeoutsError, H1ServerPolicy, H1ServerPolicyError, H1ServerRequest, H1ServerStreamEvent, H1ServerResponseStream, H1ServerResponse, H1ServerHandler};
#[cfg(feature = "transport-xhttp")]
pub use types_and_policy::H1DuplexResponse;
#[cfg(feature = "transport-xhttp")]
pub use types_and_policy::H1UploadOwner;
pub use endpoint::{H1ServerLifecycle, H1ServerConnectionEnd, H1ServerConnectionReport, H1ServerSnapshot, H1ServerEndpointReport, H1ServerEndpoint, H1ServerEndpointBuildError, H1ServerEndpointShutdownError};
pub use accept_loop::{
    H1EndpointPeerContext, serve_h1_connection, serve_h1_connection_from,
    serve_h1_connection_from_endpoint, serve_h1_connection_from_endpoint_with_mtls,
    serve_h1_connection_with_stream_shutdown,
};
mod lifetime;
mod response_shutdown;
pub use response_shutdown::H1StreamShutdown;

#[cfg(test)]
#[path = "../unit_tests/xhttp_h1_server_tests.rs"]
mod tests;
