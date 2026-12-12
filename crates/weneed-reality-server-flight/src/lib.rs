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

//! Bounded target-flight observation and exact fallback replay for a future
//! Rustls-based Reality server.
//!
//! This crate deliberately owns no socket and performs no TLS cryptography.
//! It gives the eventual server adapter a deterministic state machine whose
//! authenticated and fallback decisions consume the undecided state exactly
//! once.

mod error;
mod flight;
mod lifetime;
mod observer;
mod replay;
mod server_hello;
mod shape;

pub use error::FlightError;
pub use flight::{
    AuthenticatedTargetFlight, FallbackTargetFlight, FlightLimits, IngestReport,
    UndecidedTargetFlight,
};
pub use lifetime::{CancellationToken, FlightLifetime};
pub use replay::FallbackReader;
pub use shape::{ServerHelloShape, TargetFlightShape, TargetRecordShape, TlsRecordContentType};

/// TLS record header length: content type, legacy version, and payload length.
pub const TLS_RECORD_HEADER_LEN: usize = 5;

/// TLS 1.3 permits ciphertext to expand a 2^14-byte plaintext by at most 256
/// bytes. This is a per-record payload limit, not a handshake-flight limit.
pub const TLS13_MAX_CIPHERTEXT_PAYLOAD: usize = (1 << 14) + 256;

/// Plaintext TLS records remain limited to 2^14 bytes.
pub const TLS_MAX_PLAINTEXT_PAYLOAD: usize = 1 << 14;
