// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Shared HTTP/2 client receive-window policy for runtime-owned data-plane clients.
//!
//! RFC 9113 defaults both receive windows to 65,535 octets. That caps
//! single-stream download throughput on high-RTT paths and makes the client
//! send `WINDOW_UPDATE` frames very often. Runtime HTTP/2 clients (the HTTP/2
//! CONNECT proxy outbound and the remote rule-set fetcher) share the tier below.
//! Clients never accept server-initiated streams.

#[cfg(test)]
pub(crate) mod test_support;

/// Per-stream receive window advertised as `SETTINGS_INITIAL_WINDOW_SIZE`.
pub(crate) const H2_CLIENT_STREAM_RECEIVE_WINDOW_BYTES: u32 = 2 * 1024 * 1024;

/// Connection-level receive window, raised by an initial stream-0 `WINDOW_UPDATE`.
pub(crate) const H2_CLIENT_CONNECTION_RECEIVE_WINDOW_BYTES: u32 = 4 * 1024 * 1024;

/// `SETTINGS_MAX_CONCURRENT_STREAMS` advertised to the peer, which forbids server push streams.
const H2_CLIENT_MAX_CONCURRENT_PEER_STREAMS: u32 = 0;

// A single stream must never be able to use up the whole connection window.
const _: () =
    assert!(H2_CLIENT_CONNECTION_RECEIVE_WINDOW_BYTES > H2_CLIENT_STREAM_RECEIVE_WINDOW_BYTES);

/// Applies the shared runtime client receive windows, disables server push,
/// and refuses peer-initiated streams.
pub(crate) fn apply_client_receive_windows(
    builder: &mut h2::client::Builder,
) -> &mut h2::client::Builder {
    builder
        .initial_window_size(H2_CLIENT_STREAM_RECEIVE_WINDOW_BYTES)
        .initial_connection_window_size(H2_CLIENT_CONNECTION_RECEIVE_WINDOW_BYTES)
        .enable_push(false)
        .max_concurrent_streams(H2_CLIENT_MAX_CONCURRENT_PEER_STREAMS)
}
