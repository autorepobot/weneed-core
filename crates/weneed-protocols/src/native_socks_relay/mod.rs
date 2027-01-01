// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Shared SOCKS handshake, reply commitment and transport-specific EOF policies.
//! Transport adapters supply static futures and their own concrete reports.

#[cfg(test)]
use std::io;
#[cfg(test)]
use std::time::Instant;

#[cfg(test)]
use tokio::io::{AsyncReadExt, AsyncWriteExt};
#[cfg(test)]
use weneed_reality_server_flight::CancellationToken;

#[cfg(test)]
use crate::native_socks_transport::{
    CaptureNativeWrite, NativeFrontendReport, NativeSocksRead,
    NativeSocksWrite, NativeStreamingWrite, StreamingRelayReport,
};
#[cfg(test)]
use crate::socks_async_session::{
    AsyncSocksSessionCounters, AsyncSocksSessionError, AsyncSocksSessionEvent,
    AsyncSocksSessionObserver,
};
#[cfg(test)]
use crate::SocksSessionError;

mod bind_handshake;
#[cfg(any(test, feature = "experimental-vless-raw-async"))]
mod completion;
mod directions;
#[cfg(any(test, feature = "experimental-vless-raw-async"))]
mod idle_end;
mod policy_session;
mod streaming;
#[cfg(any(test, feature = "experimental-vless-raw-async"))]
mod supervision;
mod udp_associate;

#[cfg(feature = "experimental-vless-raw-async")]
pub(crate) use completion::upload_idle_after_response;
pub use policy_session::{
    ASYNC_SOCKS_RELAY_BUFFER_BYTES, AsyncPolicyMonitor, HandshakeCompletion, SocksSessionContext,
    serve_native_socks_io, serve_native_socks_session_with_options_and_netns,
};
pub use udp_associate::{HttpSingUotContext, serve_http_sing_uot_io};
pub use bind_handshake::{SocksReplyContext, commit_reply, drive_handshake};
pub use crate::relay_read::DownlinkBudget;
pub use streaming::{
    SocksRelayContext, SocksServeContext, SplitClientIo, close_ready,
    serve_stream_ready_with_policy_dyn, serve_stream_ready_with_policy_dyn_aligned,
};
#[cfg(feature = "experimental-vless-raw-async")]
pub use streaming::serve_stream_ready;
#[cfg(any(test, feature = "experimental-vless-raw-async"))]
pub use streaming::{
    relay_streaming_directions_with_policy_dyn,
    relay_streaming_directions_with_policy_dyn_aligned,
};
pub use directions::{relay_download, relay_download_with_policy, observe_cancellation, observe_cancellation_at};

#[cfg(test)]
#[path = "../unit_tests/inline/native_socks_relay_streaming_tests.rs"]
mod streaming_tests;
