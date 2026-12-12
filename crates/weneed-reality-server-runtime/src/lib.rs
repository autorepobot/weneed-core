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

//! Production socket and lifetime adapter for the Rustls Reality server.
//!
//! This crate owns blocking socket policy and long-lived handoff. Parsing,
//! authentication, and TLS remain in their narrower sibling crates.

mod authenticated_relay;
mod connect;
mod error;
mod io;
mod listener;
mod policy;
mod server;
mod session;
mod target;
mod tls_record;

pub use connect::RealityTargetConnector;
pub use error::{DeadlineError, RuntimeError};
pub use listener::{PendingRealityConnection, RealityListenerError, RealityServerListener};
pub use policy::{ConnectionLifetime, FlightDeadlinePolicy, FlightPhase, PhaseBudget};
pub use server::{
    AcceptedConnection, PreparedAuthenticatedHandshake, PreviewAllocation,
    RealityServerAlpnProfile, RealityServerDirectionLimit, RealityServerFallbackLimits,
    RealityServerRuntime, RuntimeLimits,
};
pub use session::{
    AuthenticatedRelayHandoff, AuthenticatedRelayTermination, AuthenticatedSession,
    CancellationAwareAuthenticatedSession, FallbackRelayTermination, FallbackSession,
};
pub use tls_record::{TlsRecordBoundary, TlsRecordReader};

pub use target::HandshakeFit;
pub(crate) use target::TargetHandshakeCapacity;
