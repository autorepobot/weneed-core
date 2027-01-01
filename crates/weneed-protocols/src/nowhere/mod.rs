// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Clean-room implementation of the Nowhere (`NW3`) transport protocol
//! (`protocol = "nowhere"` Portal inbound and Vector outbound) over TLS 1.3
//! and QUIC v1 with Morph stream and datagram masking.

mod address;
#[cfg(feature = "udp-relay")]
mod datagrams;
mod egress;
mod flow;
mod morph_tcp;
#[cfg(feature = "quic")]
mod morph_udp;
#[cfg(feature = "udp-relay")]
mod outlet;
mod portal;
#[cfg(feature = "quic")]
mod quic;
mod stream;
#[cfg(feature = "udp-relay")]
mod uot_io;
mod vector;

pub use egress::{
    NowhereEgressSupervisor, PortalEgressOutbound, PortalEgressPool, PortalEgressRegistry,
    PreparedNowhereEgressInbound, stage_nowhere_egress,
};
pub use portal::Portal;
#[cfg(feature = "quic")]
pub use quic::{
    QuicFlowReports, QuicListenerServices, prepare_nowhere_quic_endpoint, run_nowhere_quic_endpoint,
};
pub use vector::Vector;

#[cfg(test)]
mod tests;
