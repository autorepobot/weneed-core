// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::error::Error;
use std::fmt;
use std::future::poll_fn;
use std::io::{self, Read, Write};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, mpsc as std_mpsc};
use std::time::Duration;

use aws_lc_rs::rand::{SecureRandom, SystemRandom};
use bytes::{Buf, Bytes};
use h2::server::SendResponse;
use http::header::{CACHE_CONTROL, CONTENT_TYPE};
use http::{HeaderMap, HeaderName, HeaderValue, Response, StatusCode};
use weneed_reality_server_flight::CancellationToken;
use tokio::sync::{mpsc, watch};
use tokio::time::sleep;
use weneed_config_adapter::XhttpPlan;

#[cfg(any(test, feature = "test-support"))]
use crate::h2_legacy_reset_test_proof::{
    FirstObservation,
    FirstCancellation, PeerResetProof, RequestTrace, bound_io,
};
use crate::xhttp_h1_server::H1ServerStreamEvent;
use crate::xhttp_application_request::XhttpRequestPeer;
#[cfg(feature = "transport-xhttp")]
use crate::xhttp_h1_server::H1UploadOwner;
use crate::xhttp_h2_application_router::{
    XhttpH2LegacyKind, XhttpH2LegacyRequest, send_empty_response_with_headers,
};
use crate::xhttp_session_registry::{
    XhttpH2LegacySessionLease, XhttpH2UnifiedUploadReader, XhttpSessionRegistry,
    XhttpSessionRegistryError,
};

#[cfg(feature = "transport-xhttp-h3")]
#[path = "../xhttp_h3_legacy.rs"]
mod h3;
#[cfg(feature = "transport-xhttp-h3")]
pub use h3::H3LegacyRequestContext;

const DEFAULT_CHANNEL_CAPACITY: usize = 8;
const DEFAULT_PADDING_FROM: i32 = 100;
const DEFAULT_PADDING_TO: i32 = 1_000;
const DEFAULT_STREAM_UP_SERVER_SECS_FROM: i32 = 20;
const DEFAULT_STREAM_UP_SERVER_SECS_TO: i32 = 80;
const LEGACY_TRANSFER_CHUNK_BYTES: usize = 16 * 1024;
static LEGACY_PADDING_CHUNK: [u8; LEGACY_TRANSFER_CHUNK_BYTES] =
    [b'X'; LEGACY_TRANSFER_CHUNK_BYTES];

const X_ACCEL_BUFFERING: HeaderName = HeaderName::from_static("x-accel-buffering");


mod executor;
#[cfg(feature = "transport-xhttp")]
mod request_end;
#[cfg(all(test, feature = "transport-xhttp"))]
mod request_end_tests;
mod session_io;
mod vision;
mod wire_and_close;

pub use executor::{XhttpH2LegacyDispatchError, XhttpH2LegacyApplicationDispatcher, XhttpH2LegacyExecutor};
pub use session_io::{LegacySessionControl, XhttpH2LegacyApplication, XhttpH2LegacyDuplex, XhttpH2LegacyApplicationUpload, LegacyUploadReader, LegacyDownlinkWriter};
pub use wire_and_close::XhttpH2LegacyError;

#[cfg(test)]
mod tests;
#[cfg(all(test, feature = "transport-xhttp"))]
mod cancellation_tests;
