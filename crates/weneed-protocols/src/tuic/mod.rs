// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Native JSON TUIC v5 (`protocol: "tuic"`) runtime.
//!
//! `accounts` is always compiled (independent of transport feature flags) so `InboundAccountManager`
//! and `general.api` expose redacted `tuic:<12hex>` account views unconditionally; `server` and
//! `client` require `feature = "transport-tuic"`.

#[cfg(feature = "transport-tuic")]
const STREAM_HEADER_READ_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(3);

#[cfg(feature = "transport-tuic")]
fn heartbeat_interval(
    connection: &quinn::Connection,
    seconds: u64,
    explicit: bool,
) -> std::time::Duration {
    let interval = std::time::Duration::from_secs(seconds);
    if explicit {
        interval
    } else {
        weneed_quic_transport::runtime::automatic_interval(interval, connection.idle_timeout())
    }
}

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
mod uni;
#[cfg(feature = "transport-tuic")]
pub mod uot;


pub use accounts::{TuicAuthOutcome, TuicAuthenticatedUser, TuicInboundRuntime, TuicPatchError, TuicUserView};
#[cfg(feature = "transport-tuic")]
pub use client::{TuicOutboundEndpoint, TuicUploadReady};
#[cfg(feature = "udp-relay")]
#[cfg(feature = "transport-tuic")]
pub use client::{TuicUdpReader, TuicUdpWriter};
#[cfg(feature = "transport-tuic")]
pub use server::{PreparedTuicInbound, prepare_tuic_endpoint, run_tuic_endpoint};
