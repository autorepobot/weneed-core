#![forbid(unsafe_code)]
// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

#![cfg_attr(
    not(any(test, feature = "test-support")),
    forbid(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::todo,
        clippy::unimplemented,
        clippy::allow_attributes_without_reason,
    )
)]

//! Management-plane HTTP/gRPC/`WebSocket`/SSE/`ClashCompat`/Prometheus API runtime, atomic `WebUI`
//! bundle manager, and live connection/traffic statistics collector extracted from `weneed-runtime`.
//!
//! Strictly acyclic domain crate depending only on `weneed-platform-net`, `weneed-tls-certs`,
//! `weneed-dns`, `weneed-stream-transport`, `weneed-protocols`, and frozen lower-layer crates. Zero `unsafe`
//! code; zero dependency on `weneed-runtime` or `weneed-tun-platform`.

#[cfg(test)]
#[path = "../build_support/metadata.rs"]
mod build_metadata;

pub mod api_hooks;

// =========================================================================
// Internal lower-layer compatibility re-exports for moved modules
// =========================================================================

pub(crate) use {
    weneed_dns::config_driven_dns,
    weneed_platform_net::{
        event_bus,
        listener_socket,
        log_runtime::{self, LogRuntime},
        ntp_clock as ntp_sync,
        platform_network,
    },
    weneed_protocols::inbound_accounts,
    weneed_tls_certs::{live_reload, tls_client_auth},
    weneed_stream_transport::reality_async,
};

pub(crate) mod raw_tls_config {
    pub(crate) use weneed_protocols::tls_bridge::{
        AcceptServerTlsOutcome, accept_server_tls_async,
    };
    pub(crate) use weneed_tls_certs::raw_tls_config::{
        PreparedServerTls, RawTlsConfigError, prepared_server_with_admission,
    };
}

pub use api_hooks::{
    ApiAsyncStream, ApiOutboundGroupController, ApiRouteModeController, ApiStreamDialFuture,
    ApiUiStreamDialer, BoxedApiStream, OutboundGroupMemberSnapshot, OutboundGroupSelectError,
    OutboundGroupSnapshot, RouteModeSelectError, RouteModeSnapshot,
};

pub mod stats_runtime;
pub mod api_runtime;

pub use stats_runtime::{
    ActiveConnectionCounters, ActiveConnectionGuard, ActiveConnectionSnapshot,
    MAX_CONNECTION_NOTES_BYTES, NewConnectionMetadata, ScopeCounterSnapshot, StatsCollector,
    StatsRuntimeSnapshot, StatsUserKey, StatsUserRef, UserCounterSnapshot,
    format_vless_account_id,
};
