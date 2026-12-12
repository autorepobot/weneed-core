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

//! TLS configuration, browser fingerprints, client/server certificate verification,
//! ECH client/server support, kTLS offload engine, live trust/certificate reload,
//! and ACME / Cloudflare Origin CA / Local CA / OCSP certificate management.

pub mod accept_stop;
pub mod browser_tls;
pub mod cert_crypto;
pub mod cert_http;
pub mod cert_manager;
pub mod chrome_roots;
pub mod client_tls_verifier;
pub mod ech_client;
pub mod ktls_stream;
pub mod live_reload;
pub mod ntp_time_provider;
pub mod raw_tls_config;
pub mod simple_tls;
pub mod tls_client_auth;

pub use accept_stop::AcceptStopSignal;
pub use ktls_stream::ktls_fallback_warning_count;
pub use live_reload::ResourceReloadSnapshot;
pub use ntp_time_provider::NtpTimeProvider;
pub use raw_tls_config::RawTlsConfigError;
pub use simple_tls::{CertAsyncStream, CertUrlTransport};

#[cfg(test)]
#[path = "unit_tests/inline/seam_primitives_tests.rs"]
mod seam_primitives_tests;
