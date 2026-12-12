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

//! Authenticated VLESS v0 accounts and deterministic header-session states.

mod account;
mod error;
mod session;

pub use account::{Account, AccountRegistry, AuthenticatedAccount, RouteToken};
pub use error::{RegistryError, SessionError};
pub use session::{
    InboundAwaitingRequest, InboundEstablished, InboundRequestAccepted, InboundSession,
    OutboundEstablished, OutboundNew, OutboundRequestSent, OutboundSession, RequestMetadata,
};
