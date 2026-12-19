// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Hysteria 2 protocol support: account store, obfuscation, masquerade, server & client.

pub mod accounts;
#[cfg(any(feature = "transport-hysteria2", feature = "transport-mkcp"))]
pub mod blake2b;
#[cfg(feature = "transport-hysteria2")]
pub mod client;
#[cfg(feature = "transport-hysteria2")]
pub mod masquerade;
#[cfg(feature = "transport-hysteria2")]
pub mod obfs;
#[cfg(feature = "transport-hysteria2")]
pub mod protocol;
#[cfg(any(
    feature = "transport-hysteria2",
    feature = "transport-tuic",
    all(feature = "transport-nowhere", feature = "quic")
))]
pub(crate) mod quic_ech;
#[cfg(feature = "transport-hysteria2")]
pub mod server;

pub use accounts::{
    Hysteria2AuthOutcome, Hysteria2AuthenticatedUser, Hysteria2InboundRuntime, Hysteria2PatchError,
    Hysteria2UserView, account_id_for_password,
};
#[cfg(feature = "transport-hysteria2")]
pub use client::{Hysteria2OutboundEndpoint, Hysteria2UploadReady};
#[cfg(all(feature = "transport-hysteria2", feature = "udp-relay"))]
pub use client::{Hysteria2UdpReader, Hysteria2UdpWriter};
#[cfg(feature = "transport-hysteria2")]
pub use server::{
    PreparedHysteria2Inbound, prepare_hysteria2_endpoint, run_hysteria2_endpoint,
};

