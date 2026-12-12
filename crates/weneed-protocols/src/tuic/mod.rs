// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Native JSON TUIC v5 (`protocol: "tuic"`) runtime.
//!
//! `accounts` is always compiled (independent of transport feature flags) so `InboundAccountManager`
//! and `general.api` expose redacted `tuic:<12hex>` account views unconditionally; `server` and
//! `client` require `feature = "transport-tuic"`.

pub mod accounts;
#[cfg(feature = "transport-tuic")]
pub mod client;
#[cfg(feature = "transport-tuic")]
pub mod pre_auth;
#[cfg(feature = "transport-tuic")]
pub mod protocol;
#[cfg(feature = "transport-tuic")]
pub mod server;
#[cfg(feature = "transport-tuic")]
pub mod uot;


pub use accounts::{TuicAuthOutcome, TuicAuthenticatedUser, TuicInboundRuntime, TuicPatchError, TuicUserView};
#[cfg(feature = "transport-tuic")]
pub use client::{TuicOutboundEndpoint, TuicRegistry, TuicUploadReady};
#[cfg(feature = "tun-tcp")]
#[cfg(feature = "transport-tuic")]
pub use client::{TuicUdpReader, TuicUdpWriter};
#[cfg(feature = "transport-tuic")]
pub use server::{BoundTuicSocket, PreparedTuicInbound, prepare_tuic_endpoint, run_tuic_endpoint};
