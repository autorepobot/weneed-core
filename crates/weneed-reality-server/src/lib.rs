// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Stage C composition for the experimental Rustls Reality server.
//!
//! This crate owns policy and adaptation. The `weneed-reality-server-flight` crate
//! remains a policy-free incremental observer, while Rustls remains the sole
//! owner of TLS transcript, encryption, records, and handshake state.

#![forbid(unsafe_code)]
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

mod auth;
mod certificate;
mod client_hello;
mod shape_adapter;

pub use auth::{
    AuthenticatedRealityClient, RealityServerAuthError, RealityServerAuthenticator,
    RealityServerPolicy,
};
pub use certificate::{
    RealityCertificateError, RealityCertificateGenerationError, RealityCertificateMaterial,
    RealityCertificateTemplate,
};
pub use client_hello::{
    ClientHelloAccumulator, ClientHelloError, ClientHelloProgress, ParsedClientHello,
};
pub use shape_adapter::{ShapeAdapterError, rustls_server_handshake_shape};
