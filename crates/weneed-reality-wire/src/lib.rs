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

//! Wire-level Reality compatibility primitives.
//!
//! The crate owns Reality-specific authentication and verification policy while
//! the pinned local Rustls fork remains responsible for TLS state and records.

mod auth_state;
mod certificate;
mod handshake_state;
mod session_id;

pub use certificate::{
    ML_DSA_65_VERIFY_KEY_LEN, RealityCertificateVerification, RealityClientAuth,
    RealityMldsa65Verifier, RealityServerCertVerifier,
};
pub use session_id::{
    RealityAuthError, RealitySessionIdProvider, SystemUnixTime, UnixTimeError, UnixTimeSource,
};
