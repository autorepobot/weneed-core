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

//! Bounded, runtime-independent VLESS v0 wire primitives.

mod addons;
mod datagram;
mod error;
mod header;

pub use addons::HeaderAddons;
pub use datagram::{decode_datagram, encode_datagram};
pub use error::WireError;
pub use header::{
    Address, Command, Destination, MAX_REQUEST_HEADER_BYTES, RequestHeader, decode_request,
    decode_response, encode_request, encode_response,
};

/// Flow name serialized by the VLESS wire header encoder.
pub const VISION_FLOW: &str = "xtls-rprx-vision";
