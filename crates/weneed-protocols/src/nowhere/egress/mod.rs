// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Nowhere (`NW3`) `protocol = "nowhereEgress"` reverse egress extension:
//! - Portal-side indexed unified FIFO pool across TLS 1.3 standbys and QUIC v1 persistent sessions,
//!   active post-claim mTLS/policy revocation, and generation-scoped `PortalEgressOutbound`;
//! - Egress-side TLS Hydra standby pool and persistent QUIC `Stream 0` registration supervisor
//!   with two-phase hot-reload parameter convergence (`tlsPoolMax`, `tlsStandbyTtlSecs`,
//!   `reconnectIntervalSecs`) over [`crate::reverse`].

mod client;
mod hydra;
mod portal_outbound;
mod portal_pool;
mod registry;

pub use client::NowhereEgressSupervisor;
pub use portal_outbound::PortalEgressOutbound;
pub use portal_pool::PortalEgressPool;
pub(super) use registry::EgressDispatchContext;
pub use registry::{PortalEgressRegistry, PreparedNowhereEgressInbound, stage_nowhere_egress};
