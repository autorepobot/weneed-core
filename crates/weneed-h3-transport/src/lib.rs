#![forbid(unsafe_code)]
// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

#![cfg_attr(
    not(test),
    forbid(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::todo,
        clippy::unimplemented,
        clippy::allow_attributes_without_reason,
    )
)]

//! HTTP/3 physical transport substrate (Stage 2, feature-gated behind `experimental-h3`, disabled by default).
//!
//! This crate productizes the validated frozen stack: quinn 0.11.12 / quinn-proto
//! 0.11.19 / quinn-udp 0.5.16 + hyperium h3 0.0.8 / h3-quinn 0.0.10 + vendored
//! rustls 0.23.46. Design boundary: plain QUIC TLS over UDP, no REALITY, no
//! reuse of TCP assumptions or H2 connection ownership; 0-RTT is disabled in both directions.
//!
//! When `experimental-h3` is disabled, this crate compiles no QUIC/H3 code and
//! introduces none of the above packages into the dependency graph.

#[cfg(feature = "experimental-h3")]
pub use h3;
#[cfg(feature = "experimental-h3")]
pub use h3_quinn;
#[cfg(feature = "experimental-h3")]
pub use quinn;

#[cfg(feature = "experimental-h3")]
pub mod client;
#[cfg(any(feature = "experimental-h3", feature = "quic-congestion"))]
pub mod congestion;
#[cfg(feature = "experimental-h3")]
pub mod endpoint;
#[cfg(feature = "experimental-h3")]
pub mod error;
#[cfg(feature = "experimental-h3")]
pub mod interop;
#[cfg(feature = "experimental-h3")]
pub mod server;
#[cfg(feature = "experimental-h3")]
pub mod task_runtime;
#[cfg(feature = "experimental-h3")]
pub mod tls;
