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

//! Runtime-independent transport and HTTP framing state machines.

pub mod diag_observe;
pub mod http1_response;
mod packet;
mod reality;

pub use packet::{
    PacketDrain, PacketInbox, PacketInboxError, PacketInboxLimits, PacketLimitsError,
    PacketRetryPolicy, PacketSendError, PacketUpAccept, packet_payload_digest,
};
pub use reality::{
    AcceptedRealityConnection, AuthenticatedRealitySession, FallbackRealitySession,
    PhysicalRealityClientConnection, RealityClientConnectionError, RealityClientConnectionFactory,
    RealityClientConnectionLease, RealityRuntime,
};
