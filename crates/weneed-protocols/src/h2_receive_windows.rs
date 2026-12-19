// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Default HTTP/2 flow-control receive windows for data-plane clients and server carriers.

/// Per-stream initial HTTP/2 receive window (`2 MiB`) advertised by data-plane clients.
#[cfg(any(
    feature = "transport-xhttp",
    feature = "transport-legacy-http",
    feature = "transport-grpc"
))]
pub(crate) const DATA_PLANE_CLIENT_INITIAL_STREAM_WINDOW_BYTES: u32 = 2 * 1024 * 1024;

/// Connection-level HTTP/2 receive window (`4 MiB`) advertised by data-plane clients.
#[cfg(any(
    feature = "transport-xhttp",
    feature = "transport-legacy-http",
    feature = "transport-grpc"
))]
pub(crate) const DATA_PLANE_CLIENT_INITIAL_CONNECTION_WINDOW_BYTES: u32 = 4 * 1024 * 1024;

#[cfg(any(
    feature = "transport-xhttp",
    feature = "transport-legacy-http",
    feature = "transport-grpc"
))]
const _: () = assert!(
    DATA_PLANE_CLIENT_INITIAL_CONNECTION_WINDOW_BYTES
        > DATA_PLANE_CLIENT_INITIAL_STREAM_WINDOW_BYTES
);

/// Largest HTTP/2 flow-control window, `2^31 - 1` octets (RFC 9113 Section 6.9.1).
#[cfg(feature = "transport-grpc")]
pub(crate) const MAX_FLOW_CONTROL_WINDOW_BYTES: u32 = (1 << 31) - 1;

#[cfg(feature = "transport-grpc")]
const _: () =
    assert!(DATA_PLANE_CLIENT_INITIAL_CONNECTION_WINDOW_BYTES <= MAX_FLOW_CONTROL_WINDOW_BYTES);

/// Per-stream initial HTTP/2 receive window (`1 MiB`) advertised by data-plane server carriers.
#[cfg(any(feature = "transport-legacy-http", feature = "transport-grpc"))]
pub(crate) const DATA_PLANE_SERVER_INITIAL_STREAM_WINDOW_BYTES: u32 = 1024 * 1024;

/// Connection-level HTTP/2 receive window (`4 MiB`) advertised by data-plane server carriers.
#[cfg(any(feature = "transport-legacy-http", feature = "transport-grpc"))]
pub(crate) const DATA_PLANE_SERVER_INITIAL_CONNECTION_WINDOW_BYTES: u32 = 4 * 1024 * 1024;

#[cfg(any(feature = "transport-legacy-http", feature = "transport-grpc"))]
const _: () = assert!(
    DATA_PLANE_SERVER_INITIAL_CONNECTION_WINDOW_BYTES
        > DATA_PLANE_SERVER_INITIAL_STREAM_WINDOW_BYTES
);

/// Applies data-plane client HTTP/2 receive windows (`2 MiB` stream, `4 MiB` connection),
/// disables server push, and rejects server-initiated streams on `builder`.
#[cfg(any(feature = "transport-xhttp", feature = "transport-legacy-http"))]
pub(crate) fn configure_data_plane_client(
    builder: &mut h2::client::Builder,
) -> &mut h2::client::Builder {
    builder
        .initial_window_size(DATA_PLANE_CLIENT_INITIAL_STREAM_WINDOW_BYTES)
        .initial_connection_window_size(DATA_PLANE_CLIENT_INITIAL_CONNECTION_WINDOW_BYTES)
        .enable_push(false)
        .max_concurrent_streams(0)
}

/// Connection-level receive window for a client whose per-stream window is configurable.
///
/// Returns `2 * stream_window`, raised to at least the `4 MiB` data-plane client default and
/// capped at the HTTP/2 maximum of `2^31 - 1`. The result is strictly larger than
/// `stream_window` for every positive `stream_window` below `2^31 - 1`, and equal to it only
/// at that cap, which RFC 9113 permits.
#[cfg(feature = "transport-grpc")]
pub(crate) fn client_connection_window_for_stream_window(stream_window: u32) -> u32 {
    // Both bounds are constants with `min <= max` (asserted above), so `clamp` cannot panic.
    stream_window.saturating_mul(2).clamp(
        DATA_PLANE_CLIENT_INITIAL_CONNECTION_WINDOW_BYTES,
        MAX_FLOW_CONTROL_WINDOW_BYTES,
    )
}

/// Applies data-plane server HTTP/2 receive windows (`1 MiB` stream, `4 MiB` connection)
/// on `builder`.
#[cfg(any(feature = "transport-legacy-http", feature = "transport-grpc"))]
pub(crate) fn configure_data_plane_server(
    builder: &mut h2::server::Builder,
) -> &mut h2::server::Builder {
    builder
        .initial_window_size(DATA_PLANE_SERVER_INITIAL_STREAM_WINDOW_BYTES)
        .initial_connection_window_size(DATA_PLANE_SERVER_INITIAL_CONNECTION_WINDOW_BYTES)
}
